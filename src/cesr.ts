import {
  decodeIndexedSignature,
  indexedSignatureLength,
  type IndexedSignature,
} from "./qb64.js";

/**
 * Reads a CESR stream far enough to verify it: each event's exact bytes, and
 * the controller signatures attached to it.
 *
 * A stream is a sequence of framed serializations, each optionally followed by
 * attachment groups. The version string inside every event states its own byte
 * count, so framing is read from the event rather than guessed from the next
 * delimiter — the only approach that survives an attachment containing
 * something that looks like the start of an event.
 *
 * Witness receipts and first-seen replay couples travel in the same
 * attachments. They are skipped rather than parsed: this verifier judges the
 * controller's authorship, and a witness threshold is a different question
 * nobody is asking of an archived package.
 */

export interface ParsedEvent {
  /** The event's exact serialization — what a signature covers. */
  raw: string;
  /** Parsed for field access. The raw string stays authoritative. */
  sad: Record<string, unknown>;
  /**
   * Controller signatures, by their index into the signing key list and, for
   * a rotation, the prior next-key slot each one reveals.
   */
  signatures: IndexedSignature[];
}

/**
 * The version string that opens every framed event, in both the shapes KERI
 * writes one.
 *
 * 1.0 spells its byte count as six hexadecimal digits and closes with `_`
 * — `KERI10JSON00012b_`. 2.0 spells the same count as four base64 characters
 * and closes with `.` — `KERICAACAAJSONAAHo.`, where `AAHo` is 488. Both state
 * the one thing framing needs, and everything downstream works on the bytes
 * that count delimits, so this is the only place in the verifier that has to
 * know there are two spellings at all.
 *
 * Matching only the first is not a degraded answer, it is no answer: a stream
 * whose events are all 2.0 yields zero frames, and the report then says the
 * issuer has no key state rather than that its key state could not be read —
 * a well-formed credential presented to a relying party as unverifiable. Our
 * own KERIA emits 2.0, so that was every real credential.
 *
 * The six characters between protocol and `JSON` are not interpreted. Framing
 * does not depend on them, and a verifier that refused a minor version it had
 * never heard of would fail closed on exactly the events it is meant to read.
 */
const VERSION =
  /\{"v"\s*:\s*"(?:KERI|ACDC)(?:\d\dJSON(?<hex>[0-9a-f]{6})_|[A-Za-z0-9_-]{6}JSON(?<b64>[A-Za-z0-9_-]{4})\.)"/;

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** A big-endian base64 integer, as CESR writes every count and size. */
function base64Int(text: string): number {
  let value = 0;
  for (const character of text) {
    const digit = B64.indexOf(character);
    if (digit < 0) return Number.NaN;
    value = value * 64 + digit;
  }
  return value;
}

/** The byte count a version string states, whichever way it states it. */
function declaredSize(match: RegExpExecArray): number {
  const groups = match.groups ?? {};
  return groups["hex"] !== undefined
    ? parseInt(groups["hex"], 16)
    : base64Int(groups["b64"] as string);
}

interface Counter {
  /** `-A`, or `--A` in the big form. */
  code: string;
  count: number;
  /** Characters the counter itself takes. */
  size: number;
}

/**
 * The counter at `at`, or null when none starts there.
 *
 * A counter is four characters: `-`, a letter, and a two-character count. One
 * counting past 4095 is eight: `--`, a letter, and a five-character count. CESR
 * 1.0 first spelled that longer one `-0`, and it is reported here as `--`.
 */
function readCounter(text: string, at: number): Counter | null {
  if (text[at] !== "-") return null;
  const big = text[at + 1] === "-" || text[at + 1] === "0";
  const [hard, size] = big ? [3, 8] : [2, 4];
  if (at + size > text.length) return null;
  const digits = text.slice(at + hard, at + size);
  const count = base64Int(digits);
  if (Number.isNaN(count)) {
    throw new Error(`unreadable counter count: ${digits}`);
  }
  const letter = text[at + hard - 1] as string;
  return { code: big ? `--${letter}` : `-${letter}`, count, size };
}

/**
 * Controller signatures out of one attachment blob.
 *
 * Attachments come in two framings, and the same letter means different things
 * in each, so the outer group decides how its contents are read:
 *
 * - CESR 1.0: a `-V` group around `-A` controller signatures, counted one by
 *   one. `-V` is stepped into rather than skipped, because that is where KERIA
 *   puts them.
 * - CESR 2.0: a `-C` group around `-K` controller signatures, where every
 *   count is a length in quadlets.
 *
 * The events and the signatures inside are the same bytes either way.
 */
function readControllerSignatures(attachment: string): IndexedSignature[] {
  const found: IndexedSignature[] = [];
  let cursor = 0;

  for (;;) {
    const counter = readCounter(attachment, cursor);
    if (!counter) return found;
    const { code, count } = counter;
    cursor += counter.size;

    if (code === "-A" || code === "--A") {
      for (let i = 0; i < count; i += 1) {
        if (cursor >= attachment.length) return found;
        // The code in front decides the length: it differs by algorithm, and a
        // signer that moved slot writes the longer big-index form.
        const length = indexedSignatureLength(
          attachment.slice(cursor, cursor + 2),
        );
        const primitive = attachment.slice(cursor, cursor + length);
        if (primitive.length < length) return found;
        found.push(decodeIndexedSignature(primitive));
        cursor += length;
      }
      continue;
    }

    if (code === "-V" || code === "--V") {
      // An attachment group states the size of everything inside it, so its
      // contents are parsed in place — descending is what finds the signatures.
      continue;
    }

    // In 1.0 `-C` counts receipt couples, which open with a key. In 2.0 it is
    // the attachment group, which always opens with another counter.
    if ((code === "-C" || code === "--C") && attachment[cursor] === "-") {
      const end = cursor + count * 4;
      if (end > attachment.length) return found;
      found.push(...readQuadletGroups(attachment.slice(cursor, end)));
      cursor = end;
      continue;
    }

    // No 1.0 counter is spelled `-K`, so 2.0 signatures may also stand alone.
    if (code === "-K" || code === "--K") {
      const end = cursor + count * 4;
      if (end > attachment.length) return found;
      found.push(...readSignatures(attachment.slice(cursor, end)));
      cursor = end;
      continue;
    }

    // Anything else is a group this verifier does not read. Without a
    // length in characters there is no way to step over it safely, so the
    // signatures found so far are returned rather than guessed past.
    return found;
  }
}

/**
 * Controller signatures out of a CESR 2.0 attachment group.
 *
 * Every counter in one states its length in quadlets, so a group this verifier
 * does not read (witness receipts, first-seen dates) is stepped over exactly.
 */
function readQuadletGroups(group: string): IndexedSignature[] {
  const found: IndexedSignature[] = [];
  let cursor = 0;

  for (;;) {
    const counter = readCounter(group, cursor);
    if (!counter) return found;
    const start = cursor + counter.size;
    const end = start + counter.count * 4;
    if (end > group.length) return found;
    if (counter.code === "-K" || counter.code === "--K") {
      found.push(...readSignatures(group.slice(start, end)));
    }
    cursor = end;
  }
}

/** Indexed signatures laid end to end, filling the whole of `text`. */
function readSignatures(text: string): IndexedSignature[] {
  const found: IndexedSignature[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    const length = indexedSignatureLength(text.slice(cursor, cursor + 2));
    if (cursor + length > text.length) return found;
    found.push(decodeIndexedSignature(text.slice(cursor, cursor + length)));
    cursor += length;
  }
  return found;
}

/** Every framed event in a CESR stream, with its controller signatures. */
export function parseCesrStream(stream: string): ParsedEvent[] {
  const events: ParsedEvent[] = [];
  let cursor = 0;

  while (cursor < stream.length) {
    const rest = stream.slice(cursor);
    const match = VERSION.exec(rest);
    if (!match || match.index === undefined) break;

    const start = cursor + match.index;
    const size = declaredSize(match);
    if (!Number.isFinite(size) || size <= 0) break;

    // The version string counts BYTES. Slicing the string would count UTF-16
    // units and cut an event carrying any non-ASCII attribute in the wrong
    // place.
    const bytes = new TextEncoder().encode(stream.slice(start));
    const raw = new TextDecoder().decode(bytes.subarray(0, size));

    let sad: Record<string, unknown>;
    try {
      sad = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      break;
    }

    const afterEvent = start + raw.length;
    const next = VERSION.exec(stream.slice(afterEvent));
    const attachmentEnd =
      next && next.index !== undefined
        ? afterEvent + next.index
        : stream.length;

    events.push({
      raw,
      sad,
      signatures: readControllerSignatures(
        stream.slice(afterEvent, attachmentEnd),
      ),
    });
    cursor = attachmentEnd;
  }

  return events;
}
