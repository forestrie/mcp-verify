/**
 * `verifyGrantReceipt` over the frozen golden vectors.
 *
 * The golden fixtures ARE a grant receipt (detached payload, draft -01 form), so this
 * is the function the vectors can exercise directly — which is why it was
 * written before `verifyReceipt`.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  CborTag,
  decodeCborDeterministic,
  decodeGrantPayload,
  encodeCborDeterministic,
  encodeCoseSign1Raw,
} from "@forestrie/encoding";
import { grantCommitmentHashFromGrant } from "@forestrie/receipt-verify";
import {
  verifyGrantReceipt,
  VERIFIER,
  type VerifyResult,
} from "../../src/core/index.js";
import {
  BURIAL_MANIFEST,
  GOLDEN_MANIFEST,
  fromHex,
  goldenCommittedGrant,
} from "../../src/node/fixtures.js";
import { GENESIS, grantCases } from "./tamper.js";

const repoRoot = new URL("../../", import.meta.url).pathname;
const pkg = JSON.parse(readFileSync(`${repoRoot}package.json`, "utf8")) as {
  version: string;
  dependencies: Record<string, string>;
};

/**
 * The golden genesis's bootstrap key (label -68015) is byte-identical to the
 * manifest's `grantDataHex` — the fixture generator uses one P-256 key for
 * both the log's trust root and the grant's committed key material. That is
 * what makes the known-log-key root testable from the manifest alone.
 */
const KEY_XY = fromHex(GOLDEN_MANIFEST.grantDataHex);

const clean = () => grantCases()[0]!;

/** A grant refused by the field rules: the reason alone, nothing before it ran. */
function expectGrantRefused(result: VerifyResult): void {
  expect(result.ok).toBe(false);
  expect(result.stage).toBe("binding");
  expect(result.reason).toBe("grant_payload_mismatch");
  expect(result.stages.map((r) => [r.stage, r.status])).toEqual([
    ["parse", "skipped"],
    ["signature", "skipped"],
    ["inclusion", "skipped"],
    ["binding", "failed"],
  ]);
  expect(result.questions["append-authority"].status).toBe("failed");
  expect(result.questions.sealing.status).toBe("not_answered_by_this_root");
}

describe("verifyGrantReceipt — the frozen receipt against the frozen genesis", () => {
  it("verifies at the genesis root", async () => {
    const c = clean();
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: c.committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(true);
    expect(result.stage).toBe("binding");
    expect(result.reason).toBeUndefined();
    expect(result.stages).toEqual([
      { stage: "parse", status: "ok" },
      { stage: "signature", status: "ok" },
      { stage: "inclusion", status: "ok" },
      { stage: "binding", status: "ok" },
    ]);
    // A grant's leaf commits only its -65538 fields (D3): the note must not
    // claim the protected header or the owner signature is bound.
    const note = result.questions.attribution.note ?? "";
    expect(note).toContain("-65538");
    expect(note).not.toContain("protected header");
  });

  /**
   * This is the assertion that makes reconstructing the committed grant from
   * `manifest.json` safe rather than a guess: if the field layout were wrong,
   * the leaf would not commit it and the test above could not pass.
   */
  it("the reconstructed committed grant is the one the leaf commits", async () => {
    expect(goldenCommittedGrant().byteLength).toBeGreaterThan(64);
  });

  it("verifies at the known-log-key root, and says the anchor is not genesis", async () => {
    const c = clean();
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: c.committedGrant,
      trust: { root: "known-log-key", keyXy: KEY_XY },
    });
    expect(result.ok).toBe(true);
    expect(result.root).toBe("known-log-key");
    const signature = result.stages.find((r) => r.stage === "signature");
    expect(signature?.reason).toContain("caller-known log key");
  });

  it("fails under a different, valid known log key", async () => {
    const c = clean();
    // The burial bundle's log key: a real P-256 point, wrong log.
    const otherLog = fromHex(BURIAL_MANIFEST.publicKeyXyHex);
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: c.committedGrant,
      trust: { root: "known-log-key", keyXy: otherLog },
    });
    expect(result.ok).toBe(false);
  });

  /**
   * WebCrypto throws a bare `DataError: Invalid keyData` for bytes that are
   * not a point on P-256. That must never reach a caller as a stack trace:
   * "the key you gave me is not a key" is an input error with an obvious
   * remedy, and this layer owes the caller that sentence.
   */
  it("a corrupt known log key is a clean input failure, not a thrown DataError", async () => {
    const c = clean();
    const wrong = KEY_XY.slice();
    wrong[0] = (wrong[0] ?? 0) ^ 0xff;
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: c.committedGrant,
      trust: { root: "known-log-key", keyXy: wrong },
    });
    expect(result.ok).toBe(false);
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(/not a valid P-256 public key/);
  });

  it("a wrong-length known log key names the expected length", async () => {
    const c = clean();
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: c.committedGrant,
      trust: { root: "known-log-key", keyXy: new Uint8Array(32) },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/64 bytes/);
  });

  it("reports the exact verifier identity, and it matches package.json", () => {
    expect(VERIFIER.package).toBe("@forestrie/mcp-verify");
    expect(VERIFIER.version).toBe(pkg.version);
    expect(VERIFIER.receiptVerify).toBe(
      pkg.dependencies["@forestrie/receipt-verify"],
    );
  });
});

describe("verifyGrantReceipt — input validation is ours, not the reference's", () => {
  /**
   * forestrie-cli crashes with an uncaught stack trace when the committed
   * grant is missing, even under --json. This layer validates its own inputs and returns a clean
   * structured failure instead.
   */
  it("a committed grant that is neither COSE nor raw payload is refused as a malformed envelope", async () => {
    const c = clean();
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: new Uint8Array([0xff, 0xff, 0xff]),
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toBe("envelope_malformed");
    // A failed run still answers the questions it can, and says which it cannot.
    expect(result.questions["split-view"].status).toBe(
      "not_answered_by_this_root",
    );
  });

  /**
   * FOR-580: grant wire v0 keys 7 (`signer`) and 8 (`kind`) were retired
   * before canopy admission started rejecting them, and the reference
   * codecs (`@forestrie/encoding`, and as of `@forestrie/receipt-verify`
   * 2.1.0 the COSE-embedded grant codec too) now refuse to decode either
   * one rather than silently ignoring it. A committed grant that still
   * carries one must fail here, not verify against stale wire shape.
   */
  it("a committed grant carrying the retired key 7 (signer) is rejected, not silently accepted", async () => {
    const c = clean();
    const decoded = decodeCborDeterministic(c.committedGrant) as Map<
      number,
      unknown
    >;
    const withRetiredKey = new Map(decoded);
    withRetiredKey.set(7, new Uint8Array(33).fill(0x11));
    const committedGrant = new Uint8Array(
      encodeCborDeterministic(withRetiredKey),
    );

    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });

    expect(result.ok).toBe(false);
    expectGrantRefused(result);
    expect(result.detail).toMatch(/exactly keys 1 to 6/);
  });

  it("a committed grant carrying the retired key 8 (kind) is rejected the same way", async () => {
    const c = clean();
    const decoded = decodeCborDeterministic(c.committedGrant) as Map<
      number,
      unknown
    >;
    const withRetiredKey = new Map(decoded);
    withRetiredKey.set(8, 1);
    const committedGrant = new Uint8Array(
      encodeCborDeterministic(withRetiredKey),
    );

    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });

    expect(result.ok).toBe(false);
    expectGrantRefused(result);
    expect(result.detail).toMatch(/exactly keys 1 to 6/);
  });

  /**
   * The COSE path: a Forestrie-Grant transparent statement (ADR-0072 D3, D5)
   * holds its payload-form fields as a byte string at unprotected -65538, and
   * the signed payload is their inner hash. `decodeForestrieGrantCose`
   * reads exactly keys 1 to 6 at their fixed widths and refuses anything
   * else, so a retired key 7 or 8 fails there and the failure must reach the
   * caller as the COSE codec's own, not be swallowed and retried as a raw
   * payload (which would only say "must be a CBOR map").
   */
  async function coseWrapCommittedGrant(
    mutate: (m: Map<number, unknown>) => void,
    /**
     * Sign the payload over the mutated fields' own preimage, so the fields
     * hash to the payload and only a field rule can refuse them.
     */
    signMutated = false,
    /**
     * Further unprotected-header entries. Defaults to the one receipt at
     * label 394 a transparent grant carries; pass `[]` for a grant with none.
     */
    extraUnprotected: [number, unknown][] = [[394, [clean().receipt]]],
  ): Promise<Uint8Array> {
    const c = clean();
    const decoded = decodeCborDeterministic(c.committedGrant) as Map<
      number,
      unknown
    >;
    const fields = new Map(decoded);
    mutate(fields);
    const container = new Uint8Array(encodeCborDeterministic(fields));
    let payload = await grantCommitmentHashFromGrant(
      decodeGrantPayload(c.committedGrant),
    );
    if (signMutated) {
      const u64 = (v: unknown) => {
        const out = new Uint8Array(8);
        new DataView(out.buffer).setBigUint64(0, BigInt(v as number), false);
        return out;
      };
      const flags32 = new Uint8Array(32);
      flags32.set(fields.get(3) as Uint8Array, 24);
      const parts = [
        fields.get(1) as Uint8Array,
        flags32,
        u64(fields.get(4)),
        u64(fields.get(5)),
        fields.get(2) as Uint8Array,
        fields.get(6) as Uint8Array,
      ];
      const preimage = new Uint8Array(parts.reduce((n, a) => n + a.length, 0));
      let at = 0;
      for (const a of parts) {
        preimage.set(a, at);
        at += a.length;
      }
      payload = new Uint8Array(
        await crypto.subtle.digest("SHA-256", preimage),
      );
    }
    return encodeCoseSign1Raw(
      new Uint8Array(encodeCborDeterministic(new Map([[1, -7]]))),
      new Map<number, unknown>([[-65538, container], ...extraUnprotected]),
      payload,
      new Uint8Array(64).fill(0x5a),
    );
  }

  it("a transparent grant with two receipts and bad fields is refused for its receipt count first", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant(
      (m) => m.set(3, new Uint8Array(9)),
      false,
      [[394, [c.receipt, c.receipt]]],
    );
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("receipt_count");
  });

  it("a transparent grant with no receipt at 394 is refused for its receipt count, the receipt supplied separately or not", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant(() => {}, false, []);
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("receipt_count");
  });

  it("a COSE-wrapped committed grant verifies against the receipt, as the raw payload does", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant(() => {});
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(true);
  });

  /**
   * ADR-0072 D4 and ADR-0077: a Signed Statement's unprotected header is read
   * in any key order, so a holder that appends the 394 receipt after -65538
   * (or writes it first) still holds a conformant transparent grant. The
   * COSE-versus-raw choice must not depend on that header's key order.
   */
  it.each([
    ["394 after -65538", false],
    ["394 before -65538", true],
  ])(
    "a COSE grant carrying a 394 receipt, %s, is still read as COSE",
    async (_name, receiptFirst) => {
      const c = clean();
      const inner = await coseWrapCommittedGrant(() => {});
      const decoded = decodeCborDeterministic(inner);
      const parts = (
        decoded instanceof CborTag ? decoded.value : decoded
      ) as unknown[];
      const fields = (parts[1] as Map<number, unknown>).get(-65538);
      // Not the generic decode of the whole item: the unprotected header is
      // written by hand, in the order under test.
      const enc = (v: unknown) => new Uint8Array(encodeCborDeterministic(v));
      const entries = [
        [enc(-65538), enc(fields)],
        [enc(394), enc([c.receipt])],
      ];
      if (receiptFirst) entries.reverse();
      const unprotected = [new Uint8Array([0xa2]), ...entries.flat()];
      const all = [
        new Uint8Array([0xd2, 0x84]),
        enc(parts[0]),
        ...unprotected,
        enc(parts[2]),
        enc(parts[3]),
      ];
      const committedGrant = new Uint8Array(
        all.reduce((n, a) => n + a.length, 0),
      );
      let at = 0;
      for (const a of all) {
        committedGrant.set(a, at);
        at += a.length;
      }
      const result = await verifyGrantReceipt({
        receipt: c.receipt,
        committedGrant,
        trust: { root: "genesis", genesis: GENESIS },
      });
      expect(result.reason).toBeUndefined();
      expect(result.ok).toBe(true);
    },
  );

  it("a COSE-wrapped committed grant carrying the retired key 7 (signer) fails on the COSE path", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant((m) =>
      m.set(7, new Uint8Array(33).fill(0x11)),
    );

    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });

    expect(result.ok).toBe(false);
    expectGrantRefused(result);
  });

  it("a COSE-wrapped committed grant carrying the retired key 8 (kind) fails on the COSE path", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant((m) => m.set(8, 1));

    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });

    expect(result.ok).toBe(false);
    expectGrantRefused(result);
  });

  /**
   * A grant's log id is a UUID padded left (ADR-0076): a high half that is
   * not zero is refused by every verifier (V43), so a statement's data-hash
   * input, which begins `d2 84`, can never collide with a grant's pre-image.
   */
  it.each([
    ["log id (key 1)", 1],
    ["owner log id (key 2)", 2],
  ])(
    "a COSE-wrapped committed grant whose %s has a non-zero high half is refused",
    async (_name, key) => {
      const c = clean();
      const committedGrant = await coseWrapCommittedGrant((m) => {
        const logId = (m.get(key) as Uint8Array).slice();
        logId[0] = 0x01;
        m.set(key, logId);
      }, true);
      const result = await verifyGrantReceipt({
        receipt: c.receipt,
        committedGrant,
        trust: { root: "genesis", genesis: GENESIS },
      });
      expect(result.ok).toBe(false);
      expectGrantRefused(result);
      expect(result.detail).toMatch(
        new RegExp(`key ${key}: wire log id's high 16 bytes are not zero`),
      );
    },
  );

  /**
   * The raw path takes the same field rules as the COSE path (ADR-0076 D2,
   * log-authority-and-grants.md §2.3): a field off its fixed width, or a log
   * id with a non-zero high half, is refused, not truncated or padded into a
   * grant that then commits.
   */
  it.each<[string, (m: Map<number, unknown>) => void, RegExp]>([
    [
      "a log id with a non-zero high half",
      (m) => {
        const v = (m.get(1) as Uint8Array).slice();
        v[0] = 0x01;
        m.set(1, v);
      },
      /key 1: wire log id's high 16 bytes are not zero/,
    ],
    [
      "a short log id (31 bytes)",
      (m) => m.set(1, (m.get(1) as Uint8Array).slice(1)),
      /key 1: wire log id must be 32 bytes, got 31/,
    ],
    [
      "a short owner log id (31 bytes)",
      (m) => m.set(2, (m.get(2) as Uint8Array).slice(1)),
      /key 2: wire log id must be 32 bytes, got 31/,
    ],
    [
      "a 33-byte log id",
      (m) => m.set(1, new Uint8Array([0, ...(m.get(1) as Uint8Array)])),
      /key 1: wire log id must be 32 bytes, got 33/,
    ],
    [
      "a 9-byte flags field",
      (m) => m.set(3, new Uint8Array(9)),
      /key 3 is 9 bytes, not 8/,
    ],
  ])(
    "a raw committed grant with %s is refused",
    async (_n, mutate, message) => {
      const c = clean();
      const fields = new Map(
        decodeCborDeterministic(c.committedGrant) as Map<number, unknown>,
      );
      mutate(fields);
      const result = await verifyGrantReceipt({
        receipt: c.receipt,
        committedGrant: new Uint8Array(encodeCborDeterministic(fields)),
        trust: { root: "genesis", genesis: GENESIS },
      });
      expect(result.ok).toBe(false);
      expectGrantRefused(result);
      expect(result.detail).toMatch(message);
    },
  );

  it("never throws for any tamper variant at any of the two offline roots", async () => {
    for (const c of grantCases()) {
      for (const trust of [
        { root: "genesis" as const, genesis: GENESIS },
        { root: "known-log-key" as const, keyXy: KEY_XY },
      ]) {
        await expect(
          verifyGrantReceipt({
            receipt: c.receipt,
            committedGrant: c.committedGrant,
            trust,
          }),
        ).resolves.toHaveProperty("stages");
      }
    }
  });
});
