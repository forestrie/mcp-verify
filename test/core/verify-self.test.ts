/**
 * `verifySelf` over a bundle built at run time (`test/core/self-bundle.ts`):
 * a statement signed by a fresh log key, and a -01 receipt of inclusion for
 * its entry-digest under that key. The genesis root vouches for the forest
 * root log only, and the publications log is a grandchild (root, auth log,
 * publications log) that no offline walk reaches yet, so the genesis root
 * does not pass here, and the default is known-log-key.
 */
import { describe, expect, it } from "vitest";
import { BURIAL_MANIFEST, readFixture } from "../../src/node/fixtures.js";
import { verifySelf, type SelfBundle } from "../../src/core/index.js";
import { GOLDEN_MANIFEST, fromHex } from "../../src/node/fixtures.js";
import { SELF_PROVENANCE, buildSelfBundle } from "./self-bundle.js";

function flip(bytes: Uint8Array, at: number): Uint8Array {
  const out = bytes.slice();
  const i = at < 0 ? out.length + at : at;
  out[i] = (out[i] ?? 0) ^ 0xff;
  return out;
}

describe("verifySelf — the default root", () => {
  it("passes at known-log-key, the default", async () => {
    const bundle = await buildSelfBundle();
    const r = await verifySelf(bundle);
    expect(r.ok).toBe(true);
    expect(r.root).toBe("known-log-key");
    expect(r.self.statementSignature).toBe("ok");
    expect(r.self.payloadMatchesProvenance).toBe(true);
    expect(r.self.provenance).toEqual(SELF_PROVENANCE);
  });

  it("names the un-walked grant chain — known-log-key is trusted as shipped", async () => {
    const r = await verifySelf(await buildSelfBundle());
    expect(r.diagnostics.map((d) => d.code)).toContain(
      "self_chain_not_walked",
    );
  });

  it("attribution says who signed, not just that the leaf commits bytes", async () => {
    const r = await verifySelf(await buildSelfBundle());
    expect(r.questions.attribution.status).toBe("ok");
    expect(r.questions.attribution.note).toContain("log-key.xy.b64");
  });

  it("never a bare pass: every question carries a note", async () => {
    const r = await verifySelf(await buildSelfBundle());
    for (const q of [
      "sealing",
      "split-view",
      "append-authority",
      "attribution",
    ] as const) {
      expect(r.questions[q].note.length).toBeGreaterThan(10);
    }
  });
});

describe("verifySelf — genesis is not the default, and reports why", () => {
  /**
   * The genesis root vouches for the forest root log only; the publications
   * log is a grandchild (root → auth log → publications log) and no offline
   * walk reaches that far yet. This is why `verifySelf`'s default is
   * known-log-key, not genesis — docs/self-registration.md, "The grant
   * chain: recorded, not walked". A real bundle's receipt reports
   * `delegation_invalid`; this bundle's receipt is signed by its log key
   * directly, so it fails the root's signature check instead. Either way the
   * genesis root does not pass, and the un-walked chain is named.
   */
  it("does not pass under an explicit genesis root, and names the un-walked chain", async () => {
    const bundle = await buildSelfBundle();
    const r = await verifySelf(bundle, {
      root: { root: "genesis", genesis: bundle.genesis },
    });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("signature");
    expect(r.diagnostics.map((d) => d.code)).toContain(
      "self_chain_not_walked",
    );
  });
});

describe("verifySelf — tamper matrix", () => {
  it("a flipped byte in provenance.json: payloadMatchesProvenance false, FAIL", async () => {
    const bundle = await buildSelfBundle();
    // Flip a byte inside the gitCommit hex value so the JSON still parses —
    // the point of this case is a payload MISMATCH, not a parse failure.
    const tampered = flip(bundle.provenanceJson, 100);
    const r = await verifySelf({ ...bundle, provenanceJson: tampered });
    expect(r.self.payloadMatchesProvenance).toBe(false);
    expect(r.ok).toBe(false);
    // The receipt + statement pair is untouched, so (a) still mechanically
    // passes; it is the self-check in (b) that fails this closed.
    expect(r.self.statementSignature).toBe("ok");
    expect(r.questions.attribution.status).toBe("failed");
  });

  it("a flipped byte in statement.cose: FAIL at signature", async () => {
    const bundle = await buildSelfBundle();
    const tampered = flip(bundle.statementCose, -1);
    const r = await verifySelf({ ...bundle, statementCose: tampered });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("signature");
    expect(r.reason).toBe("signature_invalid");
  });

  it("a flipped byte in receipt.cbor's signature: FAIL at signature", async () => {
    const bundle = await buildSelfBundle();
    // The COSE signature is the final element of the Sign1 array, so the
    // final byte of a canonically-encoded receipt is inside it — the same
    // convention test/core/tamper.ts uses for the golden receipt.
    const tampered = flip(bundle.receipt, -1);
    const r = await verifySelf({ ...bundle, receipt: tampered });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("signature");
    expect(r.reason).toBe("signature_invalid");
  });

  it("a wrong (but validly-encoded) log-key.xy.b64: FAIL", async () => {
    const bundle = await buildSelfBundle();
    // A different real P-256 point — the golden grant-receipt fixture's log
    // key — rather than a byte flip that might land off-curve and fail for
    // the wrong reason (bad key material, not a wrong key).
    const wrongKey = fromHex(GOLDEN_MANIFEST.grantDataHex);
    const r = await verifySelf({ ...bundle, logKeyXy: wrongKey });
    expect(r.ok).toBe(false);
    expect(r.self.statementSignature).toBe("failed");
  });

  it("a bundle-shaped input with garbage bytes fails closed, never throws", async () => {
    const bundle: SelfBundle = {
      ...(await buildSelfBundle()),
      receipt: new Uint8Array([1, 2, 3]),
    };
    const r = await verifySelf(bundle);
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("parse");
  });
});

describe("verifySelf — an explicit known-accumulator root", () => {
  /**
   * The bundle ships no accumulator snapshot (docs/self-registration.md),
   * so this is necessarily a caller-supplied one. A snapshot that does not
   * hold the receipt's peak must fail split-view, exactly like every other
   * known-accumulator run in test/core/root-table.test.ts.
   */
  it("a foreign snapshot fails split-view rather than passing silently", async () => {
    const bundle = await buildSelfBundle();
    const { encodeKnownAccumulator } =
      await import("@forestrie/receipt-verify");
    const foreign = encodeKnownAccumulator({
      version: 1,
      chainId: 84532n,
      univocity: new Uint8Array(20).fill(0xab),
      logId: new Uint8Array(32).fill(0xcd),
      size: 1n,
      accumulator: [new Uint8Array(32).fill(0x11)],
      blockNumber: 1n,
      blockHash: new Uint8Array(32).fill(0xef),
    });
    const r = await verifySelf(bundle, {
      root: { root: "known-accumulator", accumulator: foreign },
    });
    expect(r.ok).toBe(false);
    expect(r.questions["split-view"].status).toBe("failed");
    // This root has its own accumulator; the un-walked-chain note is about
    // known-log-key and genesis only.
    expect(r.diagnostics.map((d) => d.code)).not.toContain(
      "self_chain_not_walked",
    );
  });
});

describe("verifySelf — a checkpoint-chain root carries the chain failure's detail", () => {
  it("passes detail and failedLink through", async () => {
    const chain = BURIAL_MANIFEST.checkpointFiles.map((f) =>
      readFixture(`golden/burial/${f}`),
    );
    // The bundle's own key does not root the burial log's chain.
    const bundle = await buildSelfBundle();
    const r = await verifySelf(bundle, {
      root: {
        root: "checkpoint-chain",
        checkpoints: chain,
        keyXy: bundle.logKeyXy,
      },
    });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/checkpoint chain did not verify/);
    expect(r.failedLink).toBeTypeOf("number");
  });
});
