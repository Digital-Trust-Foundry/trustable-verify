/**
 * The slice of CESR this verifier needs: decoding the fixed-size primitives a
 * KEL and an ACDC are built from, and encoding a digest back into one.
 *
 * A CESR primitive is `code || base64url(pad || raw)` with the leading `ps`
 * characters of the base64 overwritten by the code, where `ps` is the number of
 * pad bytes the raw length needs. For every primitive here the code is exactly
 * as long as that pad, which is what makes the round trip a slice rather than a
 * bit-level operation.
 *
 * Getting the pad wrong is the classic way to produce a 44-character string
 * that looks like a SAID and is not one: base64 of the digest alone encodes
 * different bytes than base64 of a zero byte followed by the digest.
 */

import { blake3 } from "@noble/hashes/blake3";
import { sha256 } from "@noble/hashes/sha2";
import { sha3_256 } from "@noble/hashes/sha3";

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_INDEX = new Map<string, number>(
  [...B64].map((character, index) => [character, index]),
);

/** Pad bytes a raw value of this length needs before base64 encoding. */
export function padSize(rawLength: number): number {
  return (3 - (rawLength % 3)) % 3;
}

export function base64UrlToBytes(text: string): Uint8Array {
  if (text.length % 4 !== 0) {
    throw new Error(`base64url length ${text.length} is not a multiple of 4`);
  }
  const out = new Uint8Array((text.length / 4) * 3);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    let bits = 0;
    for (let j = 0; j < 4; j += 1) {
      const value = B64_INDEX.get(text[i + j] as string);
      if (value === undefined) {
        throw new Error(`not a base64url character: ${String(text[i + j])}`);
      }
      bits = (bits << 6) | value;
    }
    out[o] = (bits >> 16) & 0xff;
    out[o + 1] = (bits >> 8) & 0xff;
    out[o + 2] = bits & 0xff;
    o += 3;
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let text = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] as number;
    const b = i + 1 < bytes.length ? (bytes[i + 1] as number) : 0;
    const c = i + 2 < bytes.length ? (bytes[i + 2] as number) : 0;
    const bits = (a << 16) | (b << 8) | c;
    text +=
      (B64[(bits >> 18) & 0x3f] as string) +
      (B64[(bits >> 12) & 0x3f] as string) +
      (B64[(bits >> 6) & 0x3f] as string) +
      (B64[bits & 0x3f] as string);
  }
  return text;
}

/**
 * Raw bytes out of a qb64 primitive whose code is as long as its pad — 32-byte
 * keys and digests under a one-character code, 49-byte keys and 64-byte
 * signatures under a two-character one, 96-byte signatures with none to strip.
 */
export function decodeQb64(text: string, rawLength: number): Uint8Array {
  const pad = padSize(rawLength);
  // The code overwrites the pad characters rather than adding to them, so the
  // primitive is exactly as long as the base64 of `pad || raw`.
  const expected = ((pad + rawLength) / 3) * 4;
  if (text.length !== expected) {
    throw new Error(
      `expected a ${expected}-character primitive for ${rawLength} raw bytes, got ${text.length}`,
    );
  }
  // The code characters are re-pad before decoding: they occupy exactly the
  // positions the pad bytes encoded into, so putting zeros back recovers the
  // original alignment.
  const decoded = base64UrlToBytes("A".repeat(pad) + text.slice(pad));
  return decoded.slice(pad);
}

/** A 32-byte digest as a CESR BLAKE3-256 primitive (`E`). */
export function encodeDigest(raw: Uint8Array): string {
  return encodeDigestAs("E", raw);
}

function encodeDigestAs(code: string, raw: Uint8Array): string {
  if (raw.length !== 32) {
    throw new Error(`a 256-bit digest is 32 bytes, got ${raw.length}`);
  }
  const padded = new Uint8Array(33);
  padded.set(raw, 1);
  return `${code}${bytesToBase64Url(padded).slice(1)}`;
}

/**
 * The 256-bit digests a next-key commitment may be written in, by CESR code.
 * Each commitment names its own algorithm, so one identifier's list can mix
 * them: our wallets commit SHA2-256 and KERI's default is BLAKE3-256.
 */
const KEY_DIGESTS: Record<string, (data: Uint8Array) => Uint8Array> = {
  E: (data) => blake3(data, { dkLen: 32 }),
  H: (data) => sha3_256(data),
  I: (data) => sha256(data),
};

/**
 * A public key's digest in the algorithm a commitment names — what a
 * pre-rotation commitment holds in place of the key it hides.
 *
 * KERI digests the key's qb64 TEXT, not its raw bytes, and the commitment's
 * own code says which algorithm to use. Null when that code names an
 * algorithm this verifier does not carry: the key then cannot be shown to
 * match, which fails closed.
 */
export function keyDigest(keyQb64: string, commitment: string): string | null {
  const code = commitment[0] ?? "";
  const hash = KEY_DIGESTS[code];
  if (!hash) return null;
  return encodeDigestAs(code, hash(new TextEncoder().encode(keyQb64)));
}

/** The signing algorithms this verifier carries. */
export type KeyAlgorithm = "Ed25519" | "ECDSA P-384";

/** A public key, decoded. */
export interface Verkey {
  algorithm: KeyAlgorithm;
  /** Whether an identifier made from this key may ever change keys. */
  transferable: boolean;
  /** 32 bytes for Ed25519; the 49-byte compressed point for P-384. */
  raw: Uint8Array;
}

/** The public key codes, as keripy writes them. */
const KEY_CODES: Record<
  string,
  { algorithm: KeyAlgorithm; transferable: boolean; rawLength: number }
> = {
  D: { algorithm: "Ed25519", transferable: true, rawLength: 32 },
  B: { algorithm: "Ed25519", transferable: false, rawLength: 32 },
  "0Q": { algorithm: "ECDSA P-384", transferable: true, rawLength: 49 },
  "0P": { algorithm: "ECDSA P-384", transferable: false, rawLength: 49 },
};

/** The entry a primitive's leading code names, one or two characters long. */
function byCode<T>(
  table: Record<string, T>,
  qb64: string,
): { code: string; entry: T } | null {
  for (const code of [qb64.slice(0, 1), qb64.slice(0, 2)]) {
    const entry = table[code];
    if (entry !== undefined) return { code, entry };
  }
  return null;
}

/** A public key, in any of the codes above. */
export function decodeVerkey(qb64: string): Verkey {
  const found = byCode(KEY_CODES, qb64);
  if (!found) {
    throw new Error(
      `not a public key this verifier reads: ${qb64.slice(0, 4)}`,
    );
  }
  const { algorithm, transferable, rawLength } = found.entry;
  return { algorithm, transferable, raw: decodeQb64(qb64, rawLength) };
}

/** Bytes of a signature, by the algorithm that made it. */
const SIGNATURE_BYTES: Record<KeyAlgorithm, number> = {
  Ed25519: 64,
  "ECDSA P-384": 96,
};

/**
 * How each indexed signature code is laid out: `code || index || ondex ||
 * signature`, the index and the prior index taking the characters given here.
 *
 * Every algorithm has a short form and a big one, written when the index and
 * the prior index differ or outgrow the short form — which is to say for any
 * identifier whose signer moved slot, and every paired wallet does. A verifier
 * that reads only the short form fails every signature such an identifier
 * makes. The widths are not the same from one algorithm to the next: `A` has
 * no room for a prior index and means "the same slot", while `0C` spells it
 * out.
 *
 * `reveals` is false for the current-only codes: they sign with a current key
 * and stand in no slot of the prior next-key list.
 */
const SIGNATURE_CODES: Record<
  string,
  { algorithm: KeyAlgorithm; reveals: boolean; index: number; ondex: number }
> = {
  A: { algorithm: "Ed25519", reveals: true, index: 1, ondex: 0 },
  B: { algorithm: "Ed25519", reveals: false, index: 1, ondex: 0 },
  "2A": { algorithm: "Ed25519", reveals: true, index: 2, ondex: 2 },
  "2B": { algorithm: "Ed25519", reveals: false, index: 2, ondex: 2 },
  "0C": { algorithm: "ECDSA P-384", reveals: true, index: 1, ondex: 1 },
  "0D": { algorithm: "ECDSA P-384", reveals: false, index: 1, ondex: 1 },
  "3C": { algorithm: "ECDSA P-384", reveals: true, index: 3, ondex: 3 },
  "3D": { algorithm: "ECDSA P-384", reveals: false, index: 3, ondex: 3 },
};

/** An indexed signature's layout, read off its code. */
function signatureLayout(qb64: string) {
  const found = byCode(SIGNATURE_CODES, qb64);
  if (!found) {
    // No known code means no known length, so nothing after it can be framed
    // either: the log is unreadable, not merely one signature short.
    throw new Error(
      `not an indexed signature this verifier reads: ${qb64.slice(0, 4)}`,
    );
  }
  const { code, entry } = found;
  const rawLength = SIGNATURE_BYTES[entry.algorithm];
  const pad = padSize(rawLength);
  const indexEnd = code.length + entry.index;
  const head = indexEnd + entry.ondex;
  return {
    ...entry,
    code,
    rawLength,
    pad,
    indexEnd,
    head,
    // The last `pad` characters of the head stand where the pad encoded to.
    length: head - pad + ((pad + rawLength) / 3) * 4,
  };
}

/** How many characters an indexed signature takes, read off its code. */
export function indexedSignatureLength(qb64: string): number {
  return signatureLayout(qb64).length;
}

/** An indexed signature, decoded. */
export interface IndexedSignature {
  /** What made it, by its own code. A key of another algorithm never matches. */
  algorithm: KeyAlgorithm;
  /** Which key in the event's own signing list made it. */
  index: number;
  /**
   * Which slot of the PREVIOUS establishment event's next-key commitments the
   * signing key reveals. Undefined for a current-only signature, which by its
   * code reveals none.
   */
  ondex?: number;
  signature: Uint8Array;
}

/**
 * An indexed signature, in any of the codes above.
 *
 * A rotation is only authorised by keys that reveal a commitment, so the prior
 * index is kept, not skipped.
 */
export function decodeIndexedSignature(qb64: string): IndexedSignature {
  const layout = signatureLayout(qb64);
  if (qb64.length !== layout.length) {
    throw new Error(
      `expected a ${layout.length}-character signature, got ${qb64.length}`,
    );
  }

  const indexText = qb64.slice(layout.code.length, layout.indexEnd);
  const index = base64Int(indexText);
  if (Number.isNaN(index)) {
    throw new Error(`unreadable signature index: ${indexText}`);
  }
  const ondexText = qb64.slice(layout.indexEnd, layout.head);
  const written = base64Int(ondexText);
  if (Number.isNaN(written)) {
    throw new Error(`unreadable signature prior index: ${ondexText}`);
  }
  if (!layout.reveals && written !== 0) {
    throw new Error(
      `a current-only signature names a prior index: ${qb64.slice(0, layout.head)}`,
    );
  }

  return {
    algorithm: layout.algorithm,
    index,
    ondex: !layout.reveals ? undefined : layout.ondex === 0 ? index : written,
    signature: decodeQb64(
      "A".repeat(layout.pad) + qb64.slice(layout.head),
      layout.rawLength,
    ),
  };
}

/** A base64url string read as a big-endian integer, NaN when unreadable. */
export function base64Int(text: string): number {
  let value = 0;
  for (const char of text) {
    const digit = B64_INDEX.get(char);
    if (digit === undefined) return Number.NaN;
    value = value * 64 + digit;
  }
  return value;
}
