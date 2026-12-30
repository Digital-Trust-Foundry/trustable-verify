import { ed25519 } from "@noble/curves/ed25519";
import { p384 } from "@noble/curves/nist";
import { parseCesrStream, type ParsedEvent } from "./cesr.js";
import {
  decodeVerkey,
  keyDigest,
  type IndexedSignature,
  type KeyAlgorithm,
} from "./qb64.js";
import { recomputeEventSaid } from "./said.js";

/**
 * Verifies a key event log and reports what it establishes.
 *
 * The KEL is the only thing in a package that carries signatures, so it is the
 * root of every other answer. Walking it means three checks at once: that each
 * event hashes to the identifier it claims, that it names the previous event's
 * digest, and that it is signed by the keys that were in force when it was
 * written — where "in force" is decided by the establishment events already
 * walked, never by the event proving itself.
 *
 * Two establishment rules sit on top of that, because without them the walk
 * proves only that the log agrees with itself:
 *
 * - the inception derives the identifier: a self-addressing identifier is the
 *   inception's own SAID, a basic one is its single key;
 * - a rotation is authorised by keys the previous establishment event
 *   committed to (KERI pre-rotation): enough of its signers must reveal a
 *   committed next-key digest to meet that event's next threshold `nt`. Keys
 *   nobody committed to may still join the new set — a newly paired device
 *   does — so long as the committed ones sign for them.
 */

export interface KelSeal {
  /** The identifier the seal points at — a registry or a credential. */
  i?: string;
  /** Sequence number of the sealed event, as written. */
  s?: string;
  /** The sealed event's SAID. This is the field an anchor is matched on. */
  d?: string;
}

export interface VerifiedKel {
  issuerAid: string;
  eventCount: number;
  /** Seals from every event whose signatures verified. */
  anchors: KelSeal[];
  /** Public keys in force after the last establishment event. */
  currentKeys: string[];
}

export interface KelFailure {
  reason: string;
  atSequence?: number;
}

const INCEPTION = new Set(["icp", "dip"]);
const ROTATION = new Set(["rot", "drt"]);

function asStringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === "string")
    : [];
}

function threshold(value: unknown): number {
  // Only the simple forms are honoured. A weighted or multi-clause threshold
  // describes a policy this verifier cannot evaluate, and treating one as "1"
  // would accept a single signature where the controller demanded several.
  if (typeof value === "string" && /^[0-9a-f]+$/i.test(value)) {
    return parseInt(value, 16);
  }
  if (typeof value === "number") return value;
  return Number.NaN;
}

function meets(count: number, required: number): boolean {
  return Number.isFinite(required) && required >= 1 && count >= required;
}

/**
 * One signature check per algorithm, each the way keripy signs.
 *
 * P-384 signs the SHA-384 of the event and writes `r || s`. Every option is
 * stated rather than left to the curve library, so a change of its defaults
 * cannot change an answer here. High-S signatures are accepted because KERI does not normalise
 * them, so about half of all genuine ones have it; refusing them would refuse
 * real histories, and a second spelling of a signature gains nobody anything
 * where signers are counted by key.
 */
const VERIFY: Record<
  KeyAlgorithm,
  (signature: Uint8Array, message: Uint8Array, key: Uint8Array) => boolean
> = {
  Ed25519: (signature, message, key) => ed25519.verify(signature, message, key),
  "ECDSA P-384": (signature, message, key) =>
    p384.verify(signature, message, key, {
      prehash: true,
      lowS: false,
      format: "compact",
    }),
};

/**
 * Every signature that verifies against the key its index names. The same key
 * may sign twice (a current-only copy beside a dual one), so callers count
 * distinct keys and slots, never signatures.
 */
function verifiedSignatures(
  event: ParsedEvent,
  keys: string[],
): IndexedSignature[] {
  const message = new TextEncoder().encode(event.raw);
  return event.signatures.filter((signature) => {
    const key = keys[signature.index];
    if (key === undefined) return false;
    try {
      const verkey = decodeVerkey(key);
      if (verkey.algorithm !== signature.algorithm) return false;
      return VERIFY[verkey.algorithm](signature.signature, message, verkey.raw);
    } catch {
      return false;
    }
  });
}

/**
 * The public key a qb64 key names, as its decoded bytes: `D` and `B` carry the
 * same 32 bytes, `0Q` and `0P` the same 49, and two spellings that differ only
 * in pad bits decode alike, while a signature verifies under every one of them
 * — so they count as one.
 */
function keyIdentity(qb64: string): string {
  try {
    return Array.from(decodeVerkey(qb64).raw, (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
  } catch {
    return qb64;
  }
}

/**
 * Signers are counted by key, not by position: a key listed twice in `k` is
 * still one signer, or one key could meet a threshold of two alone.
 */
function distinctSigners(
  signatures: IndexedSignature[],
  keys: string[],
): number {
  return new Set(
    signatures.map((signature) => keyIdentity(keys[signature.index] ?? "")),
  ).size;
}

/**
 * How many of the previous event's next-key commitments a rotation's verified
 * signatures reveal: the signing key, digested in the commitment's own
 * algorithm, must equal the commitment at the slot the signature names. One
 * slot per key, so a key committed twice still counts once.
 */
function revealedCommitments(
  signatures: IndexedSignature[],
  keys: string[],
  committed: string[],
): number {
  const revealed = new Set<number>();
  const revealing = new Set<string>();
  for (const { index, ondex } of signatures) {
    const key = keys[index];
    if (ondex === undefined || key === undefined) continue;
    if (revealing.has(keyIdentity(key)) || revealed.has(ondex)) continue;
    const commitment = committed[ondex];
    if (commitment === undefined) continue;
    if (keyDigest(key, commitment) === commitment) {
      revealed.add(ondex);
      revealing.add(keyIdentity(key));
    }
  }
  return revealed.size;
}

/** Whether an inception derives the identifier it announces. */
function derivesIdentifier(
  sad: Record<string, unknown>,
  said: string,
  keys: string[],
): boolean {
  const prefix = sad["i"];
  if (typeof prefix !== "string" || prefix === "") return false;
  // Self-addressing: the identifier is this event's SAID, which the walk has
  // already recomputed over the event with both fields blanked.
  if (prefix === said) return true;
  // Basic: the identifier is the one key it was made from, transferable or
  // not — and one that is not commits to no next key.
  if (keys.length !== 1 || keys[0] !== prefix) return false;
  try {
    return (
      decodeVerkey(prefix).transferable || asStringArray(sad["n"]).length === 0
    );
  } catch {
    return false;
  }
}

/**
 * Walk a signed KEL stream for one identifier.
 *
 * Returns the failure rather than throwing: an unverifiable KEL is an answer
 * about the credential, not an error in the verifier.
 */
export function verifyKel(
  stream: string,
  issuerAid: string,
): { kel: VerifiedKel } | { failure: KelFailure } {
  // A malformed attachment is an answer about the package, like any other
  // unverifiable log: it comes back as a failure, never as a thrown error.
  let events: ParsedEvent[];
  try {
    events = parseCesrStream(stream);
  } catch (error) {
    return {
      failure: {
        reason: `The packaged KEL could not be read: ${error instanceof Error ? error.message : String(error)}`,
      },
    };
  }
  if (events.length === 0) {
    return {
      failure: { reason: "The packaged KEL contains no readable events" },
    };
  }

  let keys: string[] = [];
  let signingThreshold = Number.NaN;
  // What the last establishment event committed to for the next rotation.
  let committed: string[] = [];
  let committedThreshold = Number.NaN;
  // An establishment event that commits to no next keys ends the identifier:
  // non-transferable from its inception, or abandoned by a rotation. Nothing
  // may follow it, or whoever later held those keys could keep anchoring.
  let ended = false;
  let previousSaid: string | null = null;
  let expectedSequence = 0;
  const anchors: KelSeal[] = [];

  for (const event of events) {
    const { sad, raw } = event;
    const type = typeof sad["t"] === "string" ? (sad["t"] as string) : "";
    const prefix = typeof sad["i"] === "string" ? (sad["i"] as string) : "";
    const said = typeof sad["d"] === "string" ? (sad["d"] as string) : "";
    const sequence = parseInt(
      typeof sad["s"] === "string" ? (sad["s"] as string) : "",
      16,
    );

    if (prefix !== issuerAid) {
      return {
        failure: {
          reason: `The packaged KEL is for ${prefix || "an unnamed identifier"}, not the issuer ${issuerAid} this credential names`,
          atSequence: sequence,
        },
      };
    }

    if (sequence !== expectedSequence) {
      return {
        failure: {
          reason: `The KEL skips from ${expectedSequence - 1} to ${sequence} — an incomplete log cannot establish key state`,
          atSequence: sequence,
        },
      };
    }

    if (recomputeEventSaid(raw) !== said) {
      return {
        failure: {
          reason: `Event ${sequence} does not hash to the identifier it carries`,
          atSequence: sequence,
        },
      };
    }

    if (previousSaid !== null && sad["p"] !== previousSaid) {
      return {
        failure: {
          reason: `Event ${sequence} does not name event ${sequence - 1} as its prior — the chain is broken`,
          atSequence: sequence,
        },
      };
    }

    const inception = INCEPTION.has(type);
    const rotation = ROTATION.has(type);

    if (ended) {
      return {
        failure: {
          reason: `Event ${sequence} follows an establishment event that committed to no next keys — the identifier could not change keys or sign again`,
          atSequence: sequence,
        },
      };
    }

    if (sequence === 0 && !inception) {
      return {
        failure: {
          reason: `Event 0 is "${type || "untyped"}", not an inception — a key history starts where its identifier was made`,
          atSequence: sequence,
        },
      };
    }
    if (sequence > 0 && inception) {
      return {
        failure: {
          reason: `Event ${sequence} is a second inception — after the first, keys change only by rotation`,
          atSequence: sequence,
        },
      };
    }

    // Establishment events carry the keys that sign them; everything else is
    // signed by whatever the last establishment event put in force. Reading an
    // interaction event's own `k` would let a forged event nominate the keys
    // that make it valid — and a rotation's own `k` is only trusted once the
    // commitment check below has passed.
    if (inception || rotation) {
      keys = asStringArray(sad["k"]);
      signingThreshold = threshold(sad["kt"]);
    }

    if (inception && !derivesIdentifier(sad, said, keys)) {
      return {
        failure: {
          reason: `Event 0 does not derive the identifier ${issuerAid} — the history was started for a different identifier`,
          atSequence: sequence,
        },
      };
    }

    if (keys.length === 0) {
      return {
        failure: {
          reason: `No key state was established before event ${sequence}`,
          atSequence: sequence,
        },
      };
    }

    const verified = verifiedSignatures(event, keys);
    if (!meets(distinctSigners(verified, keys), signingThreshold)) {
      return {
        failure: {
          reason: `Event ${sequence} is not signed by the keys in force at that point`,
          atSequence: sequence,
        },
      };
    }

    if (rotation) {
      if (committed.length === 0) {
        return {
          failure: {
            reason: `Event ${sequence} rotates keys, but the previous establishment event committed to no next keys`,
            atSequence: sequence,
          },
        };
      }
      const revealed = revealedCommitments(verified, keys, committed);
      if (!meets(revealed, committedThreshold)) {
        const required = Number.isFinite(committedThreshold)
          ? `${committedThreshold} required`
          : "and its next threshold is not a plain count this verifier can evaluate";
        return {
          failure: {
            reason: `Event ${sequence} is a rotation not authorised by the next keys the previous establishment event committed to: ${revealed} committed key${revealed === 1 ? "" : "s"} signed it, ${required}`,
            atSequence: sequence,
          },
        };
      }
    }

    if (inception || rotation) {
      committed = asStringArray(sad["n"]);
      committedThreshold = threshold(sad["nt"]);
      ended = committed.length === 0;
    }

    const seals = sad["a"];
    if (Array.isArray(seals)) {
      for (const seal of seals) {
        if (seal && typeof seal === "object") anchors.push(seal as KelSeal);
      }
    }

    previousSaid = said;
    expectedSequence += 1;
  }

  return {
    kel: {
      issuerAid,
      eventCount: events.length,
      anchors,
      currentKeys: keys,
    },
  };
}
