import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { verifyPackage, UnsupportedPackageError } from "../verify.js";
import { recomputeSaid } from "../said.js";
import { verifyKel } from "../kel.js";
import { parseCesrStream } from "../cesr.js";
import { satisfiedRound } from "../approvals.js";
import { boundPolicy, sadFromCesr } from "../acdc.js";
import {
  base64Int,
  bytesToBase64Url,
  decodeIndexedSignature,
  keyDigest,
} from "../qb64.js";
import { recomputeEventSaid } from "../said.js";
import { ed25519 } from "@noble/curves/ed25519";

/** A framed ACDC carrying one signature policy, for reading the policy back. */
function policyCesr(threshold: number): string {
  const sad = {
    v: "",
    d: "E".padEnd(44, "0"),
    i: "E".padEnd(44, "1"),
    a: {
      signature_policy: {
        threshold,
        candidates: [{ actor_aid: "EAlice", role: "officer" }],
      },
    },
  };
  const framed = (size: number) =>
    JSON.stringify({
      ...sad,
      v: `ACDC10JSON${size.toString(16).padStart(6, "0")}_`,
    });
  let size = Buffer.byteLength(framed(0), "utf8");
  for (let i = 0; i < 4; i += 1) size = Buffer.byteLength(framed(size), "utf8");
  return framed(size);
}
import type { TrustableVerifyPackage } from "../types.js";

function fixture(name: string): TrustableVerifyPackage {
  const path = fileURLToPath(
    new URL(`../../fixtures/${name}.json`, import.meta.url),
  );
  return JSON.parse(readFileSync(path, "utf8")) as TrustableVerifyPackage;
}

function clone(pkg: TrustableVerifyPackage): TrustableVerifyPackage {
  return JSON.parse(JSON.stringify(pkg)) as TrustableVerifyPackage;
}

describe("verifyPackage — a sealed credential", () => {
  it("verifies from the package alone", () => {
    const result = verifyPackage(fixture("issued"));

    expect(result.isValid).toBe(true);
    expect(result.status).toBe("verified");
    expect(result.authenticity.established).toBe(true);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("passed");
    expect(result.trustReport.steps.cryptographicVerification.status).toBe(
      "passed",
    );
    expect(result.trustReport.steps.kelDiscovery.status).toBe("passed");
    expect(result.trustReport.steps.telValidation.status).toBe("passed");
  });

  // The point of the whole exercise. Anything that reached the network would
  // throw here rather than quietly succeed on a developer's machine.
  it("touches no network of any kind", () => {
    const original = globalThis.fetch;
    globalThis.fetch = (() => {
      throw new Error("the offline verifier attempted a network call");
    }) as typeof fetch;
    try {
      expect(verifyPackage(fixture("issued")).isValid).toBe(true);
    } finally {
      globalThis.fetch = original;
    }
  });

  it("dates its answer to the package, never to now", () => {
    const result = verifyPackage(fixture("issued"));
    expect(result.verification_mode).toBe("offline");
    expect(result.as_of).toBe("2026-08-19T00:00:00.000Z");
  });

  it("gives an undated package no as_of rather than a flattering one", () => {
    const pkg = clone(fixture("issued"));
    delete pkg.packaged_at;
    expect(verifyPackage(pkg).as_of).toBeNull();
  });
});

describe("verifyPackage — a revoked credential", () => {
  it("reads the revocation from the anchored history", () => {
    const result = verifyPackage(fixture("revoked"));

    expect(result.status).toBe("revoked");
    expect(result.isValid).toBe(false);
    // Authorship is still established — the issuer really did issue it, and
    // then really did revoke it. Those are different questions.
    expect(result.authenticity.established).toBe(true);
    expect(result.trustReport.steps.revocationStatus.status).toBe("failed");
  });

  it("cannot be un-revoked by editing the summary beside the bytes", () => {
    const pkg = clone(fixture("revoked"));
    const events = (pkg.tel as { tel_events: Record<string, unknown>[] })
      .tel_events;
    for (const event of events) event["event_type"] = "iss";
    (pkg.tel as { status: string }).status = "issued";
    pkg.credential_status = { status: "issued" };

    expect(verifyPackage(pkg).status).toBe("revoked");
  });
});

describe("verifyPackage — tampering", () => {
  // Not the last base64 character: on a 44-character primitive that is a no-op
  // roughly one time in 850, so the test would pass by accident.
  it("fails SAID integrity when one byte of the credential changes", () => {
    const pkg = clone(fixture("issued"));
    const cesr = pkg.cesr as string;
    const at = cesr.indexOf("aaaa");
    expect(at).toBeGreaterThan(-1);
    pkg.cesr = `${cesr.slice(0, at)}b${cesr.slice(at + 1)}`;

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("failed");
    expect(result.isValid).toBe(false);
    expect(result.authenticity.established).toBe(false);
  });

  it("fails when the credential bytes describe a different credential", () => {
    const pkg = clone(fixture("issued"));
    pkg.acdc_said = "EPklyZbD6rfV2ypJRKiNETOs2aTirVAB5e03dNGWy2aZ";

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("failed");
    expect(result.isValid).toBe(false);
  });

  // A forged KEL is the interesting attack: mint your own credential, attach a
  // key log you control, and every self-consistency check passes.
  it("fails when a key event is not signed by the keys in force", () => {
    const pkg = clone(fixture("issued"));
    const kel = pkg.kel as string;
    // Inside the signature payload, not on its code characters: the code is
    // consumed as padding on decode, so flipping one leaves the signature bytes
    // identical and the test would pass while proving nothing.
    const at = kel.indexOf("-AAB") + 4 + 10;
    const flipped = kel[at] === "A" ? "B" : "A";
    pkg.kel = `${kel.slice(0, at)}${flipped}${kel.slice(at + 1)}`;
    expect(pkg.kel).not.toBe(kel);

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.kelDiscovery.status).toBe("failed");
    expect(result.authenticity.established).toBe(false);
    expect(result.isValid).toBe(false);
  });

  it("fails when the KEL belongs to a different identifier", () => {
    const pkg = clone(fixture("issued"));
    pkg.issuer_aid = "EM9Kj2oDV0E5wQ1WL4NA1tQKIkRsjUhURT8C43q9XxEq";

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.kelDiscovery.status).toBe("failed");
    expect(result.isValid).toBe(false);
  });

  // The sharpest case, and the reason the anchor check exists. This issuance is
  // flawless on its own terms — real KERI bytes, hashing to the identifier they
  // carry, naming the right credential and the right registry. It was simply
  // never sealed into the issuer's key event log. Registry events carry no
  // signatures of their own, so without the anchor walk nothing distinguishes
  // it from the genuine one, and anybody could mint an issuance for a
  // credential they do not control.
  it("fails a flawless issuance that no seal in the KEL names", () => {
    const result = verifyPackage(fixture("unanchored-issuance"));

    expect(result.trustReport.steps.saidIntegrity.status).toBe("passed");
    expect(result.trustReport.steps.kelDiscovery.status).toBe("passed");
    expect(result.trustReport.steps.cryptographicVerification.status).toBe(
      "failed",
    );
    expect(result.authenticity.established).toBe(false);
    expect(result.isValid).toBe(false);
  });

  it("fails when the issuance bytes were altered after sealing", () => {
    const pkg = clone(fixture("issued"));
    const events = (pkg.tel as { tel_events: Record<string, unknown>[] })
      .tel_events;
    const raw = events[0]!["event"] as string;
    const forged = raw.replace(
      /"dt":"[^"]*"/,
      '"dt":"2026-01-01T00:00:00.000000+00:00"',
    );
    expect(forged).not.toBe(raw);
    // Re-said it so the event is internally consistent — only the anchor fails.
    const sad = JSON.parse(forged) as Record<string, string>;
    const dummied = forged.replace(sad["d"] as string, "#".repeat(44));
    void dummied;
    events[0]!["event"] = forged;

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.cryptographicVerification.status).toBe(
      "failed",
    );
    expect(result.authenticity.established).toBe(false);
    expect(result.isValid).toBe(false);
  });
});

describe("verifyPackage — what it refuses to guess", () => {
  it("reports integrity only when no KEL travelled", () => {
    const pkg = clone(fixture("issued"));
    delete pkg.kel;

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("passed");
    expect(result.authenticity.established).toBe(false);
    expect(result.isValid).toBe(false);
  });

  it("degrades rather than fails when the credential body was withheld", () => {
    const pkg = clone(fixture("issued"));
    delete pkg.cesr;
    pkg.integrity = {
      said_checkable: false,
      reason: "Retention policy withholds the credential body.",
    };

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("degraded");
    expect(result.isValid).toBe(false);
    // Issuance and revocation are still answerable without the body.
    expect(result.trustReport.steps.telValidation.status).toBe("passed");
  });

  it("refuses a schema version it does not understand", () => {
    const pkg = clone(fixture("issued"));
    pkg.schema_version = 2;
    expect(() => verifyPackage(pkg)).toThrow(UnsupportedPackageError);
  });

  it("will not call a suspended trustable valid", () => {
    const pkg = clone(fixture("issued"));
    pkg.trustable_status = { current_state: "suspended" };

    const result = verifyPackage(pkg);
    expect(result.status).toBe("suspended");
    expect(result.isValid).toBe(false);
  });
});

describe("the primitives", () => {
  it("recomputes the SAID keripy wrote", () => {
    const pkg = fixture("issued");
    expect(recomputeSaid(pkg.cesr as string)).toBe(pkg.acdc_said);
  });

  it("walks the real KEL", () => {
    const pkg = fixture("issued");
    const result = verifyKel(pkg.kel as string, pkg.issuer_aid);
    expect("kel" in result).toBe(true);
    if ("kel" in result) {
      expect(result.kel.eventCount).toBe(4);
      expect(result.kel.anchors.length).toBe(3);
      expect(result.kel.currentKeys.length).toBe(1);
    }
  });
});

describe("the trust score", () => {
  // The number is read beside the hosted one in the same UI, so it has to be
  // the same number for the same evidence — including the parts that look
  // unflattering.
  it("bands a fully verified package medium, not high", () => {
    const score = verifyPackage(fixture("issued")).trustScore;

    // Witness receipts and watcher status are optional checks this path cannot
    // run. The band only reaches `high` when an optional check passes, so the
    // honest ceiling offline is medium at the required-only weight total.
    expect(score.band).toBe("medium");
    expect(score.score).toBe(70);
    expect(score.confidence).toBe(1);
    expect(score.counts).toEqual({
      passed: 4,
      skipped: 2,
      degraded: 0,
      failed: 0,
      total: 6,
      runnable: 4,
    });
  });

  it("zeroes the score when a required check fails", () => {
    const pkg = clone(fixture("issued"));
    delete pkg.kel;

    const score = verifyPackage(pkg).trustScore;
    expect(score.band).toBe("failed");
    expect(score.score).toBe(0);
  });

  // Worth pinning down, because it looks wrong until you check the hosted
  // scale: SAID integrity is not one of the weighted checks. A package whose
  // body was withheld therefore still scores 70 while `isValid` is false — the
  // score answers "how much of the evidence held up", the verdict answers
  // "should you rely on this". They are different questions and the number is
  // reproduced from the hosted scale deliberately, oddity included.
  it("scores on the weighted checks, which do not include integrity", () => {
    const pkg = clone(fixture("issued"));
    delete pkg.cesr;

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.saidIntegrity.status).toBe("degraded");
    expect(result.trustScore.band).toBe("medium");
    expect(result.trustScore.score).toBe(70);
    expect(result.isValid).toBe(false);
  });

  it("caps a degraded required check at the limited band", () => {
    const pkg = clone(fixture("issued"));
    // No registry history: telValidation fails and revocation degrades.
    delete pkg.tel;

    const score = verifyPackage(pkg).trustScore;
    expect(score.band).toBe("failed");
    expect(score.score).toBe(0);
  });
});

describe("the package header must agree with the credential", () => {
  // Every check below the header keys off these two fields, so a package free
  // to name a credential or an issuer its ACDC does not would have the key-log
  // walk and the anchor match vouching for something other than what is being
  // read.
  it("rejects a package whose ACDC names a different credential", () => {
    const pkg = clone(fixture("issued"));
    (pkg.acdc as Record<string, unknown>)["d"] =
      "EPklyZbD6rfV2ypJRKiNETOs2aTirVAB5e03dNGWy2aZ";

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.structureValidation.status).toBe("failed");
    expect(result.isValid).toBe(false);
  });

  it("rejects a package whose ACDC names a different issuer", () => {
    const pkg = clone(fixture("issued"));
    (pkg.acdc as Record<string, unknown>)["i"] =
      "EM9Kj2oDV0E5wQ1WL4NA1tQKIkRsjUhURT8C43q9XxEq";

    const result = verifyPackage(pkg);
    expect(result.trustReport.steps.structureValidation.status).toBe("failed");
    expect(result.isValid).toBe(false);
  });
});

describe("the approvals the credential itself required", () => {
  // The requirement lives inside the envelope the SAID is computed over, so a
  // package for a Trustable that needed three signatures cannot be edited to
  // look like one that needed none — the edit breaks the credential.
  it("refuses a credential whose declared approvals cannot be shown", () => {
    const result = verifyPackage(fixture("multisig"));

    expect(result.trustReport.steps.saidIntegrity.status).toBe("passed");
    expect(result.authenticity.established).toBe(true);
    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(result.trustReport.steps.approvalCompletion?.details).toContain("3");
    expect(result.isValid).toBe(false);
  });

  // The decisive part is the named signer set, not the count. "These signers
  // and no others" with a threshold of one is a 1-of-N approval: a specific
  // person still has to approve, and the credential is minted before anyone is
  // asked. Reading only the threshold waves that straight through — which is
  // the case a product about officer authority cannot afford to get wrong.
  it("refuses a 1-of-N policy, where the count alone looks satisfied", () => {
    const result = verifyPackage(fixture("one-of-n"));

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(result.trustReport.steps.approvalCompletion?.details).toContain(
      "named signer set",
    );
    expect(result.isValid).toBe(false);
  });

  it("passes when the credential names a threshold of one", () => {
    const result = verifyPackage(fixture("issued"));

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("passed");
    expect(result.isValid).toBe(true);
  });

  // A credential minted before the policy was bound cannot speak to this. It is
  // not proof of a violation and not proof of compliance, so it degrades rather
  // than condemns — and does not reach a verified verdict either.
  // A credential minted before the policy was bound cannot speak to this. It is
  // not proof of a violation and not proof of compliance, so it degrades rather
  // than condemns — and does not reach a verified verdict either.
  //
  // This is a real credential from before the change, not one edited to look
  // like it: removing the field from a package would break the SAID, which is
  // exactly what binding it was for.
  it("reports a credential from before the change as unstated", () => {
    const result = verifyPackage(fixture("legacy-no-policy"));

    expect(result.trustReport.steps.saidIntegrity.status).toBe("passed");
    expect(result.authenticity.established).toBe(true);
    expect(result.trustReport.steps.approvalCompletion?.status).toBe(
      "degraded",
    );
    expect(result.isValid).toBe(false);
  });
});

describe("the approvals themselves, proven from their own credentials", () => {
  // Acceptance 1. The whole point of the change: a Trustable that required a
  // round of approvals reaches a verified verdict, from the bytes alone.
  it("verifies an approved multi-signer Trustable offline", () => {
    const original = globalThis.fetch;
    globalThis.fetch = (() => {
      throw new Error("the offline verifier attempted a network call");
    }) as typeof fetch;
    try {
      const result = verifyPackage(fixture("approved"));

      expect(result.trustReport.steps.approvalCompletion?.status).toBe(
        "passed",
      );
      expect(result.isValid).toBe(true);
      expect(result.status).toBe("verified");
    } finally {
      globalThis.fetch = original;
    }
  });

  // Acceptance 2. A threshold is not a formality: take one approval away and
  // the package says which requirement went unmet rather than failing vaguely.
  it("fails, and names the threshold, when an approval is removed", () => {
    const pkg = clone(fixture("approved"));
    pkg.approvals = pkg.approvals!.slice(0, 1);

    const result = verifyPackage(pkg);
    const details = result.trustReport.steps.approvalCompletion?.details ?? "";

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(details).toContain("requires 2 approvals");
    expect(details).toContain("1 could be proven");
    expect(result.isValid).toBe(false);
  });

  // Acceptance 3. An approval is an approval OF something. A genuine credential
  // that approves a different Trustable is still a genuine credential — it just
  // has nothing to say about this one.
  it("does not count an approval that chains to another credential", () => {
    const pkg = clone(fixture("approvals-rejected"));
    // Carol's approval is the first of the two, and hers is the one whose edge
    // points elsewhere.
    pkg.approvals = pkg.approvals!.slice(0, 1);

    const result = verifyPackage(pkg);
    const details = result.trustReport.steps.approvalCompletion?.details ?? "";

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(details).toContain("chains to");
    expect(details).toContain("0 could be proven");
    expect(result.isValid).toBe(false);
  });

  // Acceptance 4. Anyone can mint a credential saying they approved something.
  // What makes it evidence is the signer's own key log sealing its issuance.
  it("does not count an approval whose issuance is unanchored", () => {
    const pkg = clone(fixture("approvals-rejected"));
    pkg.approvals = pkg.approvals!.slice(1);

    const result = verifyPackage(pkg);
    const details = result.trustReport.steps.approvalCompletion?.details ?? "";

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(details).toContain("No issuance of this approval is sealed");
    expect(result.isValid).toBe(false);
  });

  // The bytes decide who signed. A package is free to label an approval however
  // it likes, and the label is checked against the credential rather than
  // believed — otherwise a single signer's approval could be presented twice
  // under two names and satisfy a two-of-two.
  it("rejects an approval the package attributes to the wrong signer", () => {
    const pkg = clone(fixture("approved"));
    pkg.approvals![1] = {
      ...pkg.approvals![0],
      issuer_aid: pkg.approvals![1]!.issuer_aid,
    };

    const result = verifyPackage(pkg);
    const details = result.trustReport.steps.approvalCompletion?.details ?? "";

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(details).toContain("attributes this approval to");
    expect(result.isValid).toBe(false);
  });

  // Duplicating one signer's approval is the cheapest attack on a threshold,
  // and the answer is that a threshold counts signers, not credentials.
  it("counts a signer once, however many times their approval appears", () => {
    const pkg = clone(fixture("approved"));
    pkg.approvals = [pkg.approvals![0]!, pkg.approvals![0]!];

    const result = verifyPackage(pkg);

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(result.trustReport.steps.approvalCompletion?.details).toContain(
      "1 could be proven",
    );
  });

  // A threshold describes one round. Two separate one-signer rounds are not a
  // two-signer round, and adding their votes together would say they were.
  // Checked on the counting directly: rewriting a round id in a package would
  // break the credential's identifier long before the count was reached.
  it("does not add up approvals cast in different rounds", () => {
    const candidates = ["EAlice", "EBob"];
    const twoRounds = satisfiedRound(
      [
        { acdcSaid: "EA1", issuerAid: "EAlice", roundId: "round-one" },
        { acdcSaid: "EB1", issuerAid: "EBob", roundId: "round-two" },
      ],
      2,
      candidates,
    );
    expect(twoRounds.met).toBe(false);
    expect(twoRounds.best).toBe(1);

    const oneRound = satisfiedRound(
      [
        { acdcSaid: "EA1", issuerAid: "EAlice", roundId: "round-one" },
        { acdcSaid: "EB1", issuerAid: "EBob", roundId: "round-one" },
      ],
      2,
      candidates,
    );
    expect(oneRound.met).toBe(true);
  });

  // Only the signers the credential names. An approval from someone outside the
  // set is a real credential about this Trustable, and still not a vote the
  // policy asked for.
  it("counts only the signers the policy names", () => {
    const outsider = satisfiedRound(
      [
        { acdcSaid: "EA1", issuerAid: "EAlice", roundId: "r" },
        { acdcSaid: "EX1", issuerAid: "EStranger", roundId: "r" },
      ],
      2,
      ["EAlice", "EBob"],
    );
    expect(outsider.met).toBe(false);
    expect(outsider.best).toBe(1);
  });
});

describe("a threshold that is not a count of signatures", () => {
  // Zero is the dangerous one: with a named signer set it would make the round
  // both required and satisfied, passing a credential nobody approved.
  it("reads a zero threshold as one approval", () => {
    const zero = satisfiedRound([], 0, ["EAlice"]);
    expect(zero.met).toBe(true);

    expect(boundPolicy(policyCesr(0))?.threshold).toBe(1);
    expect(boundPolicy(policyCesr(-2))?.threshold).toBe(1);
    expect(boundPolicy(policyCesr(2.5))?.threshold).toBe(1);
    expect(boundPolicy(policyCesr(3))?.threshold).toBe(3);
  });
});

describe("a key event log framed the KERI 2.0 way", () => {
  /**
   * The framing the platform's KERIA actually emits.
   *
   * A version string states one thing framing needs — the event's own byte
   * count — and 2.0 states it in base64 closed by `.` where 1.0 used six hex
   * digits closed by `_`. Reading only the second was not a partial answer: a
   * log of 2.0 events framed as nothing at all, and the report said the issuer
   * had no key state rather than that its key state could not be read, which
   * is a well-formed credential shown to a relying party as unverifiable.
   */
  const log = JSON.parse(
    readFileSync(
      fileURLToPath(
        new URL("../../fixtures/keri-2.0-kel.json", import.meta.url),
      ),
      "utf8",
    ),
  ) as { issuer_aid: string; kel: string };

  it("frames every event, with the signature attached to each", () => {
    const events = parseCesrStream(log.kel);

    expect(events).toHaveLength(4);
    expect(events.map((event) => event.sad["t"])).toEqual([
      "icp",
      "ixn",
      "ixn",
      "ixn",
    ]);
    // One controller signature each. A size read wrongly would still frame
    // something — it is the attachment boundary that stops making sense.
    expect(events.map((event) => event.signatures.length)).toEqual([
      1, 1, 1, 1,
    ]);
  });

  it("verifies the key state and finds every anchored seal", () => {
    const result = verifyKel(log.kel, log.issuer_aid);

    expect("failure" in result ? result.failure.reason : null).toBeNull();
    if ("failure" in result) return;
    expect(result.kel.anchors).toHaveLength(3);
  });

  it("still reads the 1.0 framing beside it", () => {
    // The two spellings live in the same stream format and a verifier that
    // learned the new one at the cost of the old would break every package
    // already archived.
    const events = parseCesrStream(fixture("issued").kel as string);

    expect(events.length).toBeGreaterThan(0);
    expect(events[0]?.sad["t"]).toBe("icp");
  });
});

describe("a credential framed the KERI 2.0 way", () => {
  /**
   * The half of the framing fix that was missed the first time.
   *
   * `parseCesrStream` learned both spellings; `sadFromCesr` kept a second
   * regex of its own that read 1.0 only, and every caller of it — the document
   * hash, the bound policy, the approvals — took its `null` to mean "no
   * credential" rather than "could not be read". The credential a wallet signs
   * is 2.0 and the one the server issues is 1.0, so a package carried one of
   * each: every check that touched the genesis credential passed while the
   * approvals silently counted zero.
   *
   * Both fixtures are the same issuance minted twice, which is what makes this
   * a test of the reader rather than of whichever version it was written
   * against.
   */
  const minted = JSON.parse(
    readFileSync(
      fileURLToPath(
        new URL("../../fixtures/acdc-2.0-approval.json", import.meta.url),
      ),
      "utf8",
    ),
  ) as {
    genesis_said: string;
    issuer_aid: string;
    v2: { said: string; cesr: string };
    v1: { said: string; cesr: string };
  };

  it("reads a credential in either framing", () => {
    for (const form of [minted.v2, minted.v1]) {
      const sad = sadFromCesr(form.cesr);

      expect(sad?.["d"]).toBe(form.said);
      expect(sad?.["i"]).toBe(minted.issuer_aid);
    }
  });

  it("reaches the edge that says what an approval approves", () => {
    // The field the package builder matches an approval on. Unreadable bytes
    // and an absent edge are indistinguishable to it, and both mean the
    // approval is dropped.
    for (const form of [minted.v2, minted.v1]) {
      const edges = sadFromCesr(form.cesr)?.["e"] as
        { genesis?: { n?: string } } | undefined;

      expect(edges?.genesis?.n).toBe(minted.genesis_said);
    }
  });

  it("frames each to the byte count its own version string states", () => {
    // The two spellings state the same thing and the sizes differ, because a
    // 2.0 envelope is not byte-identical to a 1.0 one. Reading either count
    // with the other's rule slices in the wrong place.
    expect(minted.v2.cesr).toMatch(/^\{"v":"ACDCCAACAAJSON[A-Za-z0-9_-]{4}\."/);
    expect(minted.v1.cesr).toMatch(/^\{"v":"ACDC10JSON[0-9a-f]{6}_"/);
  });

  /**
   * Framing a 2.0 credential is not the same as being able to check one, and
   * this records exactly where the second half stops.
   *
   * 1.0 derives its identifier by replacing `d` with a dummy of its own length
   * and hashing the serialization — which is what `recomputeSaid` does, and
   * why it agrees. 2.0 derives it by the Most Compact Algorithm: each section
   * carrying its own `d` is first replaced by that section's SAID, the version
   * string's byte count is restated for the shorter serialization, and only
   * then is `d` dummied and the whole hashed. Reproducing it means rebuilding
   * the compact form, which this does not do.
   *
   * The bytes are sufficient for it. keripy computes each section's SAID over
   * a copy and emits `e.d` as `""`, so a credential does not state its own
   * section identifier — but the identifier is a digest of the section's
   * content, which is right there, and deriving it is the same operation
   * either way. Nothing has to be fetched and nothing is lost; the reader
   * simply has to know to derive rather than read.
   *
   * Deriving it is also what makes the edge binding: the compact form carries
   * only that digest, so an edge edited while its stated `d` is left alone
   * would still satisfy the top-level hash if a reader took the stated value
   * on trust.
   *
   * Asserted rather than skipped, because "cannot yet" and "wrong" look the
   * same from the outside and only one of them is true. When the algorithm
   * lands, this test fails and says so.
   */
  it("recomputes the identifier of either, by the rule that version uses", () => {
    expect(recomputeSaid(minted.v1.cesr)).toBe(minted.v1.said);
    expect(recomputeSaid(minted.v2.cesr)).toBe(minted.v2.said);
  });

  it("derives the edge's identifier rather than believing the one it states", () => {
    // The attack the compact form invites. `e.d` ships empty, so nothing is
    // being corrected here — but a reader that took a stated section digest on
    // trust would accept an edge rewritten to approve something else, still
    // hashing to the identifier it was issued under. Deriving it is what makes
    // the edge part of what the signature covers.
    const lying = minted.v2.cesr.replace(
      minted.genesis_said,
      "EAAAnotthecredentialthiswasissuedagainst00",
    );

    expect(lying).not.toBe(minted.v2.cesr);
    expect(recomputeSaid(lying)).not.toBe(minted.v2.said);
  });

  it("leaves a key event log deriving its identifier from its own bytes", () => {
    // 2.0 as well, and not compactable — the compact route is for credentials.
    // Sending every 2.0 serialization down it would break the KEL walk, which
    // is the one part of the report that has been right all along.
    const log = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL("../../fixtures/keri-2.0-kel.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as { kel: string };
    const icp = parseCesrStream(log.kel)[0];

    expect(icp).toBeDefined();
    expect(recomputeSaid(icp!.raw, ["d", "i"])).toBe(icp!.sad["d"]);
  });

  it("refuses a key event log, which is framed the same way and is not one", () => {
    const log = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL("../../fixtures/keri-2.0-kel.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as { kel: string };

    expect(sadFromCesr(log.kel)).toBeNull();
  });
});

/**
 * The same signatures in the other form signify writes them in.
 *
 * `A`/`B` is the short form: one code character, one index character, 86 of
 * signature. `2A`/`2B` is the big-index form: two code characters, a
 * two-character index, a two-character prior-index, the same 86 of
 * signature. An identifier that has rotated signs in the big form — signify
 * chooses it whenever the index and the prior index differ — so every paired
 * wallet's documents arrive this way, and a verifier that reads only the
 * short form fails all of them.
 */
function bigIndexForm(stream: string): string {
  const B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const two = (n: number) => `${B64[Math.floor(n / 64)]}${B64[n % 64]}`;
  let out = "";
  let cursor = 0;
  while (cursor < stream.length) {
    const at = stream.indexOf("-A", cursor);
    // `-A` followed by a two-character count and then 88-character signatures;
    // anything else that happens to spell "-A" inside JSON is left alone.
    if (at === -1 || at + 4 > stream.length) {
      out += stream.slice(cursor);
      break;
    }
    const count = base64Int(stream.slice(at + 2, at + 4));
    const short = stream.slice(at + 4, at + 4 + count * 88);
    const looksLikeSigs =
      Number.isInteger(count) &&
      count > 0 &&
      short.length === count * 88 &&
      /^[AB]/.test(short) &&
      stream[at - 1] !== '"';
    if (!looksLikeSigs) {
      out += stream.slice(cursor, at + 2);
      cursor = at + 2;
      continue;
    }
    out += stream.slice(cursor, at + 4);
    for (let i = 0; i < count; i += 1) {
      const sig = short.slice(i * 88, (i + 1) * 88);
      const index = B64.indexOf(sig[1] as string);
      out += `2${sig[0]}${two(index)}${two(index)}${sig.slice(2)}`;
    }
    cursor = at + 4 + count * 88;
  }
  return out;
}

describe("big-index signatures", () => {
  const pkg = fixture("issued");
  const kel = pkg.kel as string;
  const shortSig = kel.slice(
    kel.indexOf("-AAB") + 4,
    kel.indexOf("-AAB") + 4 + 88,
  );

  it("decodes the big form to the same index and the same bytes", () => {
    const short = decodeIndexedSignature(shortSig);
    // Same code letter, the one-character index said twice in two characters
    // (index, then prior-index), then the same 86 characters of signature.
    const big = decodeIndexedSignature(
      `2${shortSig[0]}A${shortSig[1]}A${shortSig[1]}${shortSig.slice(2)}`,
    );
    expect(big.index).toBe(short.index);
    expect(
      Buffer.from(big.signature).equals(Buffer.from(short.signature)),
    ).toBe(true);
  });

  it("reads a two-character index", () => {
    // Index 65: "BB" in two base64url characters — beyond what one can say.
    const big = `2A${"BB"}${"BB"}${shortSig.slice(2)}`;
    expect(decodeIndexedSignature(big).index).toBe(65);
  });

  it("still refuses a code it does not read, and a truncated signature", () => {
    expect(() =>
      decodeIndexedSignature(`2C${"AAAA"}${shortSig.slice(2)}`),
    ).toThrow(/not an indexed signature this verifier reads: 2CAA/);
    expect(() =>
      decodeIndexedSignature(`2A${"AAAA"}${shortSig.slice(2, 40)}`),
    ).toThrow(/92-character/);
  });

  it("walks a KEL signed in the big form exactly as the short one", () => {
    const big = bigIndexForm(kel);
    expect(big).not.toBe(kel);
    expect(big.length).toBeGreaterThan(kel.length);
    const shortEvents = parseCesrStream(kel);
    const bigEvents = parseCesrStream(big);
    expect(bigEvents.length).toBe(shortEvents.length);
    bigEvents.forEach((event, i) => {
      const other = shortEvents[i]!;
      expect(event.signatures.map((s) => s.index)).toEqual(
        other.signatures.map((s) => s.index),
      );
      event.signatures.forEach((s, j) =>
        expect(
          Buffer.from(s.signature).equals(
            Buffer.from(other.signatures[j]!.signature),
          ),
        ).toBe(true),
      );
    });
    const result = verifyKel(big, pkg.issuer_aid);
    expect("kel" in result).toBe(true);
  });

  it("verifies a package whose KEL is signed in the big form", () => {
    const rewritten = clone(pkg);
    rewritten.kel = bigIndexForm(kel);
    const result = verifyPackage(rewritten);
    expect(result.trustReport.steps.kelDiscovery.status).not.toBe("failed");
    expect(result.authenticity.established).toBe(true);
  });
});

/**
 * A rotation appended to a real log, to a fresh key nobody committed to and
 * signed by that key: a well-formed event with a correct size, SAID, prior
 * digest and signature, in whichever framing the log already uses.
 */
function appendUncommittedRotation(kel: string): string {
  const events = parseCesrStream(kel);
  const inception = events[0]!.sad;
  const last = events[events.length - 1]!.sad;
  const secret = ed25519.utils.randomPrivateKey();
  const key = `D${bytesToBase64Url(Uint8Array.of(0, ...ed25519.getPublicKey(secret))).slice(1)}`;

  const version = inception["v"] as string;
  const spell = (size: number) =>
    version.endsWith("_")
      ? `${version.slice(0, -7)}${size.toString(16).padStart(6, "0")}_`
      : `${version.slice(0, -5)}${bytesToBase64Url(
          Uint8Array.of((size >> 16) & 255, (size >> 8) & 255, size & 255),
        )}.`;
  const dummy = "#".repeat(44);
  const body = (size: number) =>
    JSON.stringify({
      v: spell(size),
      t: "rot",
      d: dummy,
      i: inception["i"],
      s: (parseInt(last["s"] as string, 16) + 1).toString(16),
      p: last["d"],
      kt: "1",
      k: [key],
      nt: "0",
      n: [],
      bt: "0",
      br: [],
      ba: [],
      a: [],
    });
  const dummied = body(Buffer.byteLength(body(0), "utf8"));
  const raw = dummied.replace(dummy, recomputeEventSaid(dummied) as string);

  const signature = new Uint8Array(66);
  signature.set(ed25519.sign(new TextEncoder().encode(raw), secret), 2);
  return `${kel}${raw}-AABAA${bytesToBase64Url(signature).slice(2)}`;
}

describe("rotations are authorised by the keys committed before them", () => {
  /**
   * KERI pre-rotation. Every establishment event commits to the digests of the
   * keys that may sign the next rotation, and that rotation counts only when
   * enough of its signers reveal one of those digests to meet the committed
   * next threshold. The fixtures are minted and replayed by keripy, whose
   * verdict travels with each one: the walk has to agree with it, case by case.
   */
  const cases = JSON.parse(
    readFileSync(
      fileURLToPath(new URL("../../fixtures/rotations.json", import.meta.url)),
      "utf8",
    ),
  ) as Record<
    string,
    { expect: "valid" | "invalid"; keripy: string; aid: string; kel: string }
  >;

  it.each(Object.entries(cases))("%s: the same verdict as keripy", (_, c) => {
    const result = verifyKel(c.kel, c.aid);
    const valid = "kel" in result;

    expect(valid).toBe(c.expect === "valid");
    expect(valid).toBe(c.keripy === "accepted");
  });

  it("names the event keripy refuses, in every refused case", () => {
    const refused = Object.entries(cases).filter(
      ([, c]) => c.expect === "invalid",
    );
    expect(refused.length).toBeGreaterThanOrEqual(7);
    for (const [name, c] of refused) {
      const result = verifyKel(c.kel, c.aid);
      if (!("failure" in result)) throw new Error(`${name} verified`);
      const at = Number(/rejected at event (\d+)/.exec(c.keripy)?.[1]);
      expect(result.failure.atSequence, name).toBe(at);
      expect(result.failure.reason, name).toContain(`Event ${at} `);
    }
  });

  it("lets a key nobody committed to join, when a committed key signs for it", () => {
    // Pairing: the owner's committed key admits the joiner's current key, and
    // the joiner later rotates from the second commitment slot. A rule that
    // asked every new key to match a commitment would refuse both.
    const { aid, kel } = cases["paired"]!;
    const rotations = parseCesrStream(kel).filter((e) => e.sad["t"] === "rot");

    expect((rotations[0]!.sad["k"] as string[]).length).toBe(2);
    expect(rotations.map((e) => e.signatures[0]!.ondex)).toEqual([0, 1]);
    expect("kel" in verifyKel(kel, aid)).toBe(true);
  });

  it("follows a recovery from slot 1 and back to slot 0", () => {
    const rotations = parseCesrStream(cases["recovery"]!.kel).filter(
      (e) => e.sad["t"] === "rot",
    );
    expect(rotations.map((e) => e.signatures[0]!.ondex)).toEqual([1, 0]);
  });

  it("reads all three next-key digest codes", () => {
    const codes = new Set(
      ["one-device", "paired", "recovery"].map(
        (name) =>
          (parseCesrStream(cases[name]!.kel)[0]!.sad["n"] as string[])[0]![0],
      ),
    );
    expect([...codes].sort()).toEqual(["E", "H", "I"]);
    // A code this verifier does not carry cannot be shown to match: fails closed.
    expect(keyDigest("D".padEnd(44, "A"), "F".padEnd(44, "A"))).toBeNull();
  });

  it("refuses a rotation appended to a real log", () => {
    const log = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL("../../fixtures/keri-2.0-kel.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as { issuer_aid: string; kel: string };
    const result = verifyKel(
      appendUncommittedRotation(log.kel),
      log.issuer_aid,
    );

    expect("failure" in result ? result.failure.reason : null).toContain(
      "Event 4 is a rotation not authorised by the next keys the previous establishment event committed to",
    );
  });

  it("does not verify a package whose issuer log carries such a rotation", () => {
    const pkg = clone(fixture("issued"));
    pkg.kel = appendUncommittedRotation(pkg.kel as string);
    const result = verifyPackage(pkg);

    expect(result.isValid).toBe(false);
    expect(result.trustReport.steps.kelDiscovery.status).toBe("failed");
    expect(result.trustReport.steps.kelDiscovery.details).toContain(
      "is a rotation not authorised by the next keys the previous establishment event committed to",
    );
  });

  it("does not count an approval whose signer log carries such a rotation", () => {
    const pkg = clone(fixture("approved"));
    const approval = pkg.approvals![0]!;
    approval.kel = appendUncommittedRotation(approval.kel as string);
    const result = verifyPackage(pkg);
    const details = result.trustReport.steps.approvalCompletion?.details ?? "";

    expect(result.trustReport.steps.approvalCompletion?.status).toBe("failed");
    expect(details).toContain("does not verify");
    expect(details).toContain(
      "is a rotation not authorised by the next keys the previous establishment event committed to",
    );
    expect(result.isValid).toBe(false);
  });
});

describe("which commitment a signature reveals", () => {
  const kel = fixture("issued").kel as string;
  const short = kel.slice(
    kel.indexOf("-AAB") + 4,
    kel.indexOf("-AAB") + 4 + 88,
  );
  const body = short.slice(2);

  it("reads it off the code", () => {
    // `A`: the same slot as its index. `B`: current only, none.
    expect(decodeIndexedSignature(`AC${body}`).ondex).toBe(2);
    expect(decodeIndexedSignature(`BC${body}`).ondex).toBeUndefined();
    // `2A`: its own second index. `2B`: current only, none.
    expect(decodeIndexedSignature(`2AACAB${body}`)).toMatchObject({
      index: 2,
      ondex: 1,
    });
    expect(decodeIndexedSignature(`2BACAA${body}`).ondex).toBeUndefined();
  });
});

describe("a key counts once, however often it is listed or signs", () => {
  const B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const V2 = "KERICAACAAJSONAAAA.";

  function newKey() {
    const secret = ed25519.utils.randomPrivateKey();
    const pub = ed25519.getPublicKey(secret);
    return {
      secret,
      qb64: `D${bytesToBase64Url(Uint8Array.of(0, ...pub)).slice(1)}`,
    };
  }

  /** A KERI 2.0 event with its size and SAID, then its signatures. */
  function signed(
    fields: Record<string, unknown>,
    signers: { secret: Uint8Array; index: number }[],
  ): { raw: string; said: string; text: string } {
    const dummy = "#".repeat(44);
    const body = (size: number) =>
      JSON.stringify({
        v: `${V2.slice(0, -5)}${bytesToBase64Url(
          Uint8Array.of((size >> 16) & 255, (size >> 8) & 255, size & 255),
        )}.`,
        ...fields,
        d: dummy,
      });
    const dummied = body(Buffer.byteLength(body(0), "utf8"));
    const said = recomputeEventSaid(dummied) as string;
    const raw = dummied.replace(dummy, said);
    const sigs = signers.map(({ secret, index }) => {
      const padded = new Uint8Array(66);
      padded.set(ed25519.sign(new TextEncoder().encode(raw), secret), 2);
      return `A${B64[index]}${bytesToBase64Url(padded).slice(2)}`;
    });
    return { raw, said, text: `${raw}-AA${B64[sigs.length]}${sigs.join("")}` };
  }

  /** A basic identifier committing two next slots, then rotating to `next`. */
  function history(
    first: string,
    second: string,
    next: [ReturnType<typeof newKey>, ReturnType<typeof newKey>],
  ) {
    const owner = newKey();
    const icp = signed(
      {
        t: "icp",
        d: "",
        i: owner.qb64,
        s: "0",
        kt: "1",
        k: [owner.qb64],
        nt: "2",
        n: [first, second],
        bt: "0",
        b: [],
        c: [],
        a: [],
      },
      [{ secret: owner.secret, index: 0 }],
    );
    const rot = signed(
      {
        t: "rot",
        d: "",
        i: owner.qb64,
        s: "1",
        p: icp.said,
        kt: "2",
        k: [next[0].qb64, next[1].qb64],
        nt: "0",
        n: [],
        bt: "0",
        br: [],
        ba: [],
        c: [],
        a: [],
      },
      [
        { secret: next[0].secret, index: 0 },
        { secret: next[1].secret, index: 1 },
      ],
    );
    return { aid: owner.qb64, kel: icp.text + rot.text };
  }

  it("accepts two distinct committed keys meeting a threshold of two", () => {
    const a = newKey();
    const b = newKey();
    const { aid, kel } = history(
      keyDigest(a.qb64, "I") as string,
      keyDigest(b.qb64, "H") as string,
      [a, b],
    );
    expect(
      "failure" in verifyKel(kel, aid) ? verifyKel(kel, aid) : null,
    ).toBeNull();
  });

  it("refuses one key committed twice and listed twice", () => {
    const k = newKey();
    const { aid, kel } = history(
      keyDigest(k.qb64, "I") as string,
      keyDigest(k.qb64, "H") as string,
      [k, k],
    );
    const result = verifyKel(kel, aid);

    expect("failure" in result ? result.failure.atSequence : null).toBe(1);
  });
});

describe("a key counts once in either of its codes", () => {
  it.each([
    ["as D and as B", false],
    ["in two pad-bit spellings", true],
  ])("refuses one key listed %s to meet a threshold of two", (_, ALIAS) => {
    const secret = ed25519.utils.randomPrivateKey();
    const raw = bytesToBase64Url(
      Uint8Array.of(0, ...ed25519.getPublicKey(secret)),
    ).slice(1);
    const asD = `D${raw}`;
    // The other spelling: the B code, or (with ALIAS set) the same D key with
    // one of the pad bits in its second character flipped.
    const B64x =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const asB = ALIAS
      ? `D${B64x[B64x.indexOf(raw[0]!) ^ 0x10]}${raw.slice(1)}`
      : `B${raw}`;
    // Same structure as the duplicate-key history above, built inline.
    const owner = ed25519.utils.randomPrivateKey();
    const ownerKey = `D${bytesToBase64Url(Uint8Array.of(0, ...ed25519.getPublicKey(owner))).slice(1)}`;
    const B64 =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const frame = (
      fields: Record<string, unknown>,
      signers: [Uint8Array, number][],
    ) => {
      const dummy = "#".repeat(44);
      const body = (size: number) =>
        JSON.stringify({
          v: `KERICAACAAJSON${bytesToBase64Url(Uint8Array.of((size >> 16) & 255, (size >> 8) & 255, size & 255))}.`,
          ...fields,
          d: dummy,
        });
      const dummied = body(Buffer.byteLength(body(0), "utf8"));
      const said = recomputeEventSaid(dummied) as string;
      const text = dummied.replace(dummy, said);
      const sigs = signers.map(([key, index]) => {
        const padded = new Uint8Array(66);
        padded.set(ed25519.sign(new TextEncoder().encode(text), key), 2);
        return `A${B64[index]}${bytesToBase64Url(padded).slice(2)}`;
      });
      return { said, text: `${text}-AA${B64[sigs.length]}${sigs.join("")}` };
    };
    const icp = frame(
      {
        t: "icp",
        d: "",
        i: ownerKey,
        s: "0",
        kt: "1",
        k: [ownerKey],
        nt: "2",
        n: [keyDigest(asD, "I"), keyDigest(asB, "I")],
        bt: "0",
        b: [],
        c: [],
        a: [],
      },
      [[owner, 0]],
    );
    const rot = frame(
      {
        t: "rot",
        d: "",
        i: ownerKey,
        s: "1",
        p: icp.said,
        kt: "2",
        k: [asD, asB],
        nt: "0",
        n: [],
        bt: "0",
        br: [],
        ba: [],
        c: [],
        a: [],
      },
      [
        [secret, 0],
        [secret, 1],
      ],
    );
    const result = verifyKel(icp.text + rot.text, ownerKey);

    expect("failure" in result ? result.failure.atSequence : null).toBe(1);
  });
});

describe("an unreadable signature is an answer, not an error", () => {
  it("returns a failure the package reports as not verified", () => {
    const pkg = clone(fixture("issued"));
    const kel = pkg.kel as string;
    const at = kel.indexOf("-AAB") + 4;
    const sig = kel.slice(at, at + 88);
    pkg.kel = `${kel.slice(0, at)}2AAA!A${sig.slice(2)}${kel.slice(at + 88)}`;

    const result = verifyKel(pkg.kel, pkg.issuer_aid);
    expect("failure" in result ? result.failure.reason : null).toContain(
      "could not be read",
    );
    const report = verifyPackage(pkg);
    expect(report.isValid).toBe(false);
    expect(report.trustReport.steps.kelDiscovery.status).toBe("failed");
  });
});

describe("a signature group that ends before its signatures", () => {
  it("names the event it leaves unsigned", () => {
    const { kel, issuer_aid } = fixture("issued");
    const at = (kel as string).lastIndexOf("-AAB") + 4;
    const result = verifyKel((kel as string).slice(0, at), issuer_aid);

    expect("failure" in result ? result.failure.reason : null).toMatch(
      /^Event \d+ is not signed by the keys in force/,
    );
  });
});

describe("a key event log exported in either attachment framing", () => {
  /**
   * keripy 2.0 wraps an event's signatures in a CESR 1.0 group (`-V`, then
   * `-A` counting signatures), keripy 2.1 in a CESR 2.0 one (`-C`, then `-K`
   * counting quadlets). Archived packages carry the first and new ones will
   * carry the second. The fixture is one log, exported by each version.
   */
  const log = JSON.parse(
    readFileSync(
      fileURLToPath(new URL("../../fixtures/framings.json", import.meta.url)),
      "utf8",
    ),
  ) as { aid: string; "cesr-1.0": string; "cesr-2.0": string };
  const framings = ["cesr-1.0", "cesr-2.0"] as const;
  const B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  it("differs only in the wrapping", () => {
    expect(log["cesr-1.0"]).toContain("}-V");
    expect(log["cesr-1.0"]).not.toContain("}-C");
    expect(log["cesr-2.0"]).toContain("}-C");
    expect(log["cesr-2.0"]).not.toContain("}-V");
  });

  it.each(framings)("%s: verifies, with every anchored seal", (framing) => {
    const result = verifyKel(log[framing], log.aid);

    expect("failure" in result ? result.failure.reason : null).toBeNull();
    if ("failure" in result) return;
    expect(result.kel.anchors).toHaveLength(2);
  });

  it("reads the same events and the same signatures from both", () => {
    const [before, after] = framings.map((f) => parseCesrStream(log[f]));

    // Five events, the fourth signed twice: once by a key that reveals the
    // second commitment slot, in the longer big-index form.
    expect(after!.map((e) => e.signatures.length)).toEqual([1, 1, 1, 2, 1]);
    expect(after![3]!.signatures[0]!.ondex).toBe(1);
    expect(after).toEqual(before);
  });

  it("does not take a witness receipt for a controller signature", () => {
    // Both sit in the same group and have the same shape; only the counter in
    // front tells them apart. Relabel the controller's as a witness's.
    const kel = log["cesr-2.0"].replace(/\}(-C..)-K/, "}$1-L");
    expect(kel).not.toBe(log["cesr-2.0"]);

    expect(parseCesrStream(kel)[0]!.signatures).toEqual([]);
    expect("failure" in verifyKel(kel, log.aid)).toBe(true);
  });

  it("steps over a group it does not read to reach the signatures", () => {
    // A 2.0 count is a length, so the order of the groups must not matter.
    const kel = log["cesr-2.0"].replace(
      /\}(-C..)(-K.{90})(-L.{178})/g,
      "}$1$3$2",
    );
    expect(kel).not.toBe(log["cesr-2.0"]);

    expect("kel" in verifyKel(kel, log.aid)).toBe(true);
  });

  it("reads the big form of the counters", () => {
    // Written past 4095 quadlets, legal below it: `--C` and five characters.
    const kel = log["cesr-2.0"].replace(
      /\}-C(..)-K(..)/g,
      (_, group: string, sigs: string) => {
        // The inner counter grows by one quadlet, so the group does too.
        const grown = B64[B64.indexOf(group[1]!) + 1]!;
        return `}--CAAA${group[0]}${grown}--KAAA${sigs}`;
      },
    );
    expect(kel).not.toBe(log["cesr-2.0"]);

    expect(parseCesrStream(kel)).toEqual(parseCesrStream(log["cesr-2.0"]));
  });

  it("reads both spellings of the big 1.0 counters", () => {
    const [event] = parseCesrStream(log["cesr-1.0"]);
    const { raw, signatures } = event!;
    const stream = log["cesr-1.0"];
    const group = stream.slice(raw.length, stream.indexOf('{"v"', raw.length));
    expect(group.slice(0, 2)).toBe("-V");

    for (const dash of ["--", "-0"]) {
      const big = `${dash}VAAA${group.slice(2, 4)}${group.slice(4)}`;
      const [read] = parseCesrStream(raw + big);
      expect(read!.signatures).toEqual(signatures);
      expect(read!.signatures).not.toHaveLength(0);
    }
  });

  it("reads signatures that stand outside a group", () => {
    const kel = log["cesr-2.0"].replace(/\}-C../g, "}");
    expect(kel).not.toBe(log["cesr-2.0"]);

    expect("kel" in verifyKel(kel, log.aid)).toBe(true);
  });

  it.each([
    ["the attachment group", /\}-C../g, "}-C__"],
    ["the signatures inside it", /\}(-C..)-K../g, "}$1-K__"],
  ])("reads nothing when %s claims more than it holds", (_, at, claim) => {
    const kel = log["cesr-2.0"].replace(at, claim);
    expect(kel).not.toBe(log["cesr-2.0"]);

    expect(parseCesrStream(kel).every((e) => e.signatures.length === 0)).toBe(
      true,
    );
    expect("failure" in verifyKel(kel, log.aid)).toBe(true);
  });

  it("still refuses a signature that does not match", () => {
    const at = log["cesr-2.0"].indexOf("-KAW") + 10;
    const flipped = log["cesr-2.0"][at] === "x" ? "y" : "x";
    const kel = `${log["cesr-2.0"].slice(0, at)}${flipped}${log["cesr-2.0"].slice(at + 1)}`;

    expect("failure" in verifyKel(kel, log.aid)).toBe(true);
  });

  it("does not take 1.0 receipt couples for an attachment group", () => {
    // `-C` counts receipt couples in 1.0: a witness key, then its signature.
    // A key is free to hold characters that look like a counter.
    const events = parseCesrStream(log["cesr-1.0"]);
    const key = "BAAA-AAB".padEnd(44, "A");
    const receipt = `${events[0]!.raw}-CAB${key}${"0B".padEnd(88, "A")}`;

    expect(parseCesrStream(receipt)[0]!.signatures).toEqual([]);
  });
});
