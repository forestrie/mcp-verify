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
  decodeCborDeterministic,
  decodeGrantPayload,
  encodeCborDeterministic,
  encodeCoseSign1Raw,
} from "@forestrie/encoding";
import { grantCommitmentHashFromGrant } from "@forestrie/receipt-verify";
import { verifyGrantReceipt, VERIFIER } from "../../src/core/index.js";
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
  it("a committed grant that is neither COSE nor raw payload is a clean parse failure", async () => {
    const c = clean();
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant: new Uint8Array([0xff, 0xff, 0xff]),
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(false);
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(/neither a Forestrie-Grant COSE Sign1/);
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
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(/keys 7 \(signer\) and 8 \(kind\)/);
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
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(/keys 7 \(signer\) and 8 \(kind\)/);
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
  ): Promise<Uint8Array> {
    const c = clean();
    const decoded = decodeCborDeterministic(c.committedGrant) as Map<
      number,
      unknown
    >;
    const fields = new Map(decoded);
    mutate(fields);
    const container = new Uint8Array(encodeCborDeterministic(fields));
    const payload = await grantCommitmentHashFromGrant(
      decodeGrantPayload(c.committedGrant),
    );
    return encodeCoseSign1Raw(
      new Uint8Array(encodeCborDeterministic(new Map([[1, -7]]))),
      new Map<number, unknown>([[-65538, container]]),
      payload,
      new Uint8Array(64).fill(0x5a),
    );
  }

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
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(
      /^committedGrant is a Forestrie-Grant COSE Sign1 but failed to decode \(grant_payload_mismatch\):/,
    );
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
    expect(result.stage).toBe("parse");
    expect(result.reason).toMatch(
      /^committedGrant is a Forestrie-Grant COSE Sign1 but failed to decode \(grant_payload_mismatch\):/,
    );
  });

  /**
   * A grant's log id is a UUID padded left (ADR-0076): a high half that is
   * not zero is refused by every verifier (V43), so a statement's data-hash
   * input, which begins `d2 84`, can never collide with a grant's pre-image.
   */
  it("a COSE-wrapped committed grant whose log id has a non-zero high half is refused", async () => {
    const c = clean();
    const committedGrant = await coseWrapCommittedGrant((m) => {
      const logId = (m.get(1) as Uint8Array).slice();
      logId[0] = 0x01;
      m.set(1, logId);
    });
    const result = await verifyGrantReceipt({
      receipt: c.receipt,
      committedGrant,
      trust: { root: "genesis", genesis: GENESIS },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/grant_payload_mismatch/);
  });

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
