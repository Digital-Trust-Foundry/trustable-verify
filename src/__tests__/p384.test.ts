import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { p384 } from "@noble/curves/nist";
import { verifyPackage } from "../verify.js";
import { verifyKel } from "../kel.js";
import { parseCesrStream } from "../cesr.js";
import { recomputeEventSaid } from "../said.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  decodeIndexedSignature,
  decodeVerkey,
  keyDigest,
} from "../qb64.js";
import type { TrustableVerifyPackage } from "../types.js";

function fixture<T>(name: string): T {
  const path = fileURLToPath(
    new URL(`../../fixtures/${name}.json`, import.meta.url),
  );
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

type Case = {
  expect: "valid" | "invalid";
  keripy: string;
  aid: string;
  kel: string;
};

const cases = fixture<Record<string, Case>>("p384");
const HALF_ORDER = p384.CURVE.n >> 1n;

/** The controller signatures of the last event in a log. */
function lastSignatures(name: string) {
  return parseCesrStream(cases[name]!.kel).at(-1)!.signatures;
}

function sOf(signature: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(signature.slice(48)).toString("hex")}`);
}

describe("key event logs signed with P-384", () => {
  it.each(Object.entries(cases))("%s: the same verdict as keripy", (_, c) => {
    const valid = "kel" in verifyKel(c.kel, c.aid);

    expect(valid).toBe(c.expect === "valid");
    expect(valid).toBe(c.keripy === "accepted");
  });

  it("names the event keripy refuses, wherever the log can be read", () => {
    const refused = Object.entries(cases).filter(
      ([name, c]) =>
        c.expect === "invalid" && name !== "current-only-names-slot",
    );
    expect(refused.length).toBe(7);
    for (const [name, c] of refused) {
      const result = verifyKel(c.kel, c.aid);
      if (!("failure" in result)) throw new Error(`${name} verified`);
      const at = Number(/rejected at event (\d+)/.exec(c.keripy)?.[1]);
      expect(result.failure.atSequence, name).toBe(at);
    }
  });

  it("changes algorithm without changing the identifier", () => {
    const { aid, kel } = cases["moved"]!;
    const events = parseCesrStream(kel);
    const keys = events
      .filter((event) => event.sad["t"] !== "ixn")
      .map((event) => decodeVerkey((event.sad["k"] as string[])[0]!));

    expect(new Set(events.map((event) => event.sad["i"]))).toEqual(
      new Set([aid]),
    );
    expect(keys.map((key) => key.algorithm)).toEqual([
      "Ed25519",
      "Ed25519",
      "ECDSA P-384",
    ]);
    expect(events.flatMap((e) => e.signatures.map((s) => s.algorithm))).toEqual(
      ["Ed25519", "Ed25519", "ECDSA P-384", "ECDSA P-384"],
    );
    const result = verifyKel(kel, aid);
    expect("kel" in result ? result.kel.anchors.length : 0).toBe(1);
  });

  it("accepts S in either half of its range, as KERI does", () => {
    // Half of all genuine signatures have the high one. A verifier that insists
    // on the low one passes any suite that happens to hold none of them.
    expect(sOf(lastSignatures("low-s")[0]!.signature) <= HALF_ORDER).toBe(true);
    expect(sOf(lastSignatures("high-s")[0]!.signature) > HALF_ORDER).toBe(true);
  });
});

describe("the layout of a P-384 signature", () => {
  const body = "A".repeat(128);

  it("spells the prior index out even in the short form", () => {
    expect(decodeIndexedSignature(`0CCB${body}`)).toMatchObject({
      algorithm: "ECDSA P-384",
      index: 2,
      ondex: 1,
    });
    expect(decodeIndexedSignature(`0DCA${body}`)).toMatchObject({ index: 2 });
    expect(decodeIndexedSignature(`0DCA${body}`).ondex).toBeUndefined();
  });

  it("takes three characters for each index in the big form", () => {
    // "ABB" is 65, beyond what one character can say.
    expect(decodeIndexedSignature(`3CABBAAC${body}`)).toMatchObject({
      index: 65,
      ondex: 2,
    });
    expect(decodeIndexedSignature(`3DABBAAA${body}`).ondex).toBeUndefined();
  });

  it("refuses a current-only code that names a prior slot", () => {
    for (const text of [`0DAB${body}`, `3DAAAAAB${body}`]) {
      expect(() => decodeIndexedSignature(text)).toThrow(/names a prior index/);
    }
  });

  it("refuses a primitive that is not as long as its code says", () => {
    expect(() => decodeIndexedSignature(`0CAA${body.slice(4)}`)).toThrow(
      /expected a 132-character signature, got 128/,
    );
    expect(() => decodeVerkey(`0Q${"A".repeat(62)}`)).toThrow(/68-character/);
  });
});

/** Rewrites the only signature of a log's last event. */
function resign(kel: string, change: (raw: Uint8Array) => Uint8Array): string {
  const at = kel.lastIndexOf("0CAA");
  const raw = base64UrlToBytes(kel.slice(at + 4, at + 132));
  return kel.slice(0, at + 4) + bytesToBase64Url(change(raw));
}

describe("a P-384 signature that proves nothing", () => {
  const { aid, kel } = cases["moved"]!;

  it("rewrites the log only where it means to", () => {
    expect(resign(kel, (raw) => raw)).toBe(kel);
    expect(
      "kel" in
        verifyKel(
          resign(kel, (raw) => raw),
          aid,
        ),
    ).toBe(true);
  });

  it.each([
    ["all zeros", () => new Uint8Array(96)],
    [
      "R set to zero",
      (raw: Uint8Array) =>
        Uint8Array.of(...new Uint8Array(48), ...raw.slice(48)),
    ],
    [
      "S set to zero",
      (raw: Uint8Array) =>
        Uint8Array.of(...raw.slice(0, 48), ...new Uint8Array(48)),
    ],
    [
      "R and S swapped",
      (raw: Uint8Array) => Uint8Array.of(...raw.slice(48), ...raw.slice(0, 48)),
    ],
  ])("refuses %s", (_, change) => {
    const result = verifyKel(resign(kel, change), aid);
    expect("failure" in result ? result.failure.atSequence : null).toBe(3);
  });
});

describe("a P-384 key counts once in either of its codes", () => {
  const secret = p384.utils.randomPrivateKey();
  const point = bytesToBase64Url(
    Uint8Array.of(0, 0, ...p384.getPublicKey(secret, true)),
  ).slice(2);

  /** A signed KERI 2.0 event with a correct size and SAID. */
  function frame(fields: Record<string, unknown>, signers: number[]) {
    const dummy = "#".repeat(44);
    const body = (size: number) =>
      JSON.stringify({
        v: `KERICAACAAJSON${bytesToBase64Url(Uint8Array.of(size >> 16, (size >> 8) & 255, size & 255))}.`,
        ...fields,
      }).replaceAll('"SAID"', `"${dummy}"`);
    const dummied = body(Buffer.byteLength(body(0), "utf8"));
    const said = recomputeEventSaid(dummied) as string;
    const text = dummied.replaceAll(dummy, said);
    const signature = p384.sign(new TextEncoder().encode(text), secret, {
      prehash: true,
    });
    const sigs = signers.map(
      (index) =>
        `0C${"AB"[index]}${"AB"[index]}${bytesToBase64Url(signature.toCompactRawBytes())}`,
    );
    return { said, text: `${text}-AA${"ABC"[sigs.length]}${sigs.join("")}` };
  }

  function inception(threshold: string, keys: string[], signers: number[]) {
    return frame(
      {
        t: "icp",
        d: "SAID",
        i: "SAID",
        s: "0",
        kt: threshold,
        k: keys,
        nt: "1",
        n: [keyDigest(keys[0]!, "E")],
        bt: "0",
        b: [],
        c: [],
        a: [],
      },
      signers,
    );
  }

  it("verifies the control: one key, one signature", () => {
    const { said, text } = inception("1", [`0Q${point}`], [0]);
    expect("kel" in verifyKel(text, said)).toBe(true);
  });

  it.each([
    ["twice", `0Q${point}`],
    ["as 0Q and as 0P", `0P${point}`],
  ])("refuses one key listed %s to meet a threshold of two", (_, alias) => {
    const { said, text } = inception("2", [`0Q${point}`, alias], [0, 1]);
    const result = verifyKel(text, said);
    expect("failure" in result ? result.failure.reason : null).toContain(
      "Event 0 is not signed by the keys in force",
    );
  });
});

describe("a basic identifier that can never change keys", () => {
  const { aid, kel } = cases["born-basic-fixed"]!;

  it("is refused when its inception commits to a next key", () => {
    // Same event with a commitment added, so its size and SAID are restated.
    const sad = parseCesrStream(kel)[0]!.sad;
    const body = (size: number) =>
      JSON.stringify({
        ...sad,
        v: `KERICAACAAJSON${bytesToBase64Url(Uint8Array.of(size >> 16, (size >> 8) & 255, size & 255))}.`,
        d: "#".repeat(44),
        nt: "1",
        n: [keyDigest(aid, "E")],
      });
    const dummied = body(Buffer.byteLength(body(0), "utf8"));
    const text = dummied.replace(
      "#".repeat(44),
      recomputeEventSaid(dummied) as string,
    );
    const result = verifyKel(text, aid);

    expect(aid.startsWith("0P")).toBe(true);
    expect("failure" in result ? result.failure.reason : null).toContain(
      "Event 0 does not derive the identifier",
    );
  });
});

describe("packages from an issuer that moved to P-384", () => {
  const packages =
    fixture<Record<"before" | "after", TrustableVerifyPackage>>("p384-issuer");

  it.each(["before", "after"] as const)(
    "verifies the credential issued %s the move",
    (name) => {
      const result = verifyPackage(packages[name]);

      expect(result.status).toBe("verified");
      expect(result.isValid).toBe(true);
      expect(result.authenticity.established).toBe(true);
    },
  );

  it("is one issuer throughout, and only the later seal is signed with P-384", () => {
    const { before, after } = packages;
    const events = parseCesrStream(after.kel as string);
    const sealedWith = (said: string) =>
      events.find((event) =>
        ((event.sad["a"] ?? []) as { i?: string }[]).some((s) => s.i === said),
      )!.signatures[0]!.algorithm;

    expect(before.issuer_aid).toBe(after.issuer_aid);
    expect(sealedWith(before.acdc_said)).toBe("Ed25519");
    expect(sealedWith(after.acdc_said)).toBe("ECDSA P-384");
  });

  it("does not verify once a P-384 signature in the log is altered", () => {
    const pkg = structuredClone(packages.after);
    pkg.kel = (pkg.kel as string).replace(
      /0CAA(.)/,
      (_, first: string) => `0CAA${first === "A" ? "B" : "A"}`,
    );
    const result = verifyPackage(pkg);

    expect(result.isValid).toBe(false);
    expect(result.trustReport.steps.kelDiscovery.status).toBe("failed");
  });
});
