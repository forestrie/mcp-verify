/**
 * What adopting @forestrie/receipt-verify 3.2.0's shared checkpoint-chain
 * verifier changed: `mmrStart` is enforced, several ERC-1271 attestations are
 * accepted and each one accounted for, and the attached-peak bug that the
 * known-accumulator and checkpoint-chain roots inherited is gone.
 * Everything is generated at run time; the forbidden-fetch setup is active.
 */
import { describe, expect, it } from "vitest";
import {
  decodeCborDeterministic,
  encodeCborDeterministic,
} from "@forestrie/encoding";
import {
  recomputeReceiptPeak,
  verifyReceipt,
  type TrustRoot,
  type VerifyResult,
} from "../../src/core/index.js";
import {
  buildEs256Cert,
  buildLink,
  coveringLink,
  leafUnixSeconds,
  newEs256Root,
  twoLinks,
} from "./chain-links.js";
import {
  attestationFor,
  buildContractCert,
  buildKs256Fixture,
  encodedAttestationFor,
  type Ks256Fixture,
} from "./ks256-fixture.js";
import {
  FIXTURE_IDTIMESTAMP,
  RECEIPT_PROTECTED_HEADER,
  buildStatement,
  leafAt,
} from "./receipt-01.js";
import {
  encodeInclusionReceipt,
  encodeTsLeafData,
  statementEntryDigest,
} from "@forestrie/receipt-verify";
import { CborTag } from "@forestrie/encoding";
import {
  decodeKnownAccumulator,
  encodeKnownAccumulator,
  encodeKs256Attestation,
} from "@forestrie/receipt-verify";
import { snapshotOverPeaks } from "./accumulator.js";

const STATEMENT = buildStatement(
  new TextEncoder().encode("a chain-rooted statement"),
);

async function fixture(
  opts?: Parameters<typeof buildKs256Fixture>[1],
): Promise<Ks256Fixture> {
  return buildKs256Fixture(await statementEntryDigest(STATEMENT), opts);
}

function run(
  fx: Ks256Fixture,
  trust: TrustRoot,
  atts: { one?: Uint8Array; many?: Uint8Array[] } = {},
  statement: Uint8Array = STATEMENT,
  receipt: Uint8Array = fx.receipt,
): Promise<VerifyResult> {
  return verifyReceipt({
    receipt,
    statement,
    trust,
    ...(atts.one !== undefined ? { ks256Attestation: atts.one } : {}),
    ...(atts.many !== undefined ? { ks256Attestations: atts.many } : {}),
  });
}

describe("checkpoint-chain: mmrStart is enforced", () => {
  const limits = (fx: Ks256Fixture, mmrStart: bigint) => {
    const t = leafUnixSeconds(fx);
    return { mmrStart, mmrEnd: 65535n, issuedAt: t - 60, expiresAt: t + 3600 };
  };

  it("rejects a link signed below mmrStart with delegation_out_of_range", async () => {
    const fx = await fixture();
    const root = await newEs256Root();
    // The link signs size 3: size-1 = 2 < mmrStart 3.
    const cert = await buildEs256Cert(root, fx, limits(fx, 3n));
    const r = await run(fx, {
      root: "checkpoint-chain",
      checkpoints: [await coveringLink(fx, cert)],
      keyXy: root.keyXy,
    });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("delegation_out_of_range");
    expect(r.failedLink).toBe(0);
    expect(r.diagnostics.map((d) => d.code)).toContain(
      "delegation_limit_violation",
    );
    expect(
      r.diagnostics.find((d) => d.code === "delegation_limit_violation")
        ?.message,
    ).toMatch(/mmrStart/);
  });

  it("the lower bound is exact: mmrStart == size-1 passes", async () => {
    const fx = await fixture();
    const root = await newEs256Root();
    const cert = await buildEs256Cert(root, fx, limits(fx, 2n));
    const r = await run(fx, {
      root: "checkpoint-chain",
      checkpoints: [await coveringLink(fx, cert)],
      keyXy: root.keyXy,
    });
    expect(r.ok).toBe(true);
  });

  it("applies to a non-covering link too", async () => {
    const fx = await fixture();
    const root = await newEs256Root();
    const live = await buildEs256Cert(root, fx, limits(fx, 0n));
    // Link 0 signs size 1: size-1 = 0 < mmrStart 1.
    const late = await buildEs256Cert(root, fx, limits(fx, 1n));
    const r = await run(fx, {
      root: "checkpoint-chain",
      checkpoints: await twoLinks(fx, late, live),
      keyXy: root.keyXy,
    });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("delegation_out_of_range");
    expect(r.failedLink).toBe(0);
  });
});

describe("checkpoint-chain: several attestations (a Safe that rotated its delegate)", () => {
  /** Two links, each under its own contract-signed certificate. */
  async function rotated() {
    const fx = await fixture({ contractRoot: true });
    const raw = new Uint8Array(
      (await crypto.subtle.exportKey(
        "raw",
        fx.sealer.publicKey,
      )) as ArrayBuffer,
    );
    const a = buildContractCert(fx, raw, 1);
    const b = buildContractCert(fx, raw, 2);
    const trust: TrustRoot = {
      root: "checkpoint-chain",
      checkpoints: await twoLinks(fx, a.cert, b.cert),
      genesis: fx.genesis,
    };
    const att = (c: typeof a) =>
      encodedAttestationFor(fx, {
        digest: c.certDigest,
        signatureHash: c.certSignatureHash,
      });
    return { fx, trust, a, b, attA: att(a), attB: att(b), att };
  }

  it("passes with one attestation per certificate and reports each", async () => {
    const { fx, trust, attA, attB } = await rotated();
    const r = await run(fx, trust, { many: [attA, attB] });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.unused).toEqual([]);
    expect(r.ks256Attestations?.used).toHaveLength(2);
    expect(r.ks256Attestations?.used.map((u) => [u.index, u.links])).toEqual([
      [0, [0]],
      [1, [1]],
    ]);
    expect(r.ks256Attestations?.used[0]).toMatchObject({
      chainId: "84532",
      blockNumber: "1234",
    });
    // The singular report stays: the first attestation that carried the run.
    expect(r.ks256Attestation?.blockNumber).toBe("1234");
    expect(r.diagnostics.map((d) => d.code)).toContain(
      "ks256_attested_guarantee",
    );
    expect(r.diagnostics.map((d) => d.code)).not.toContain(
      "ks256_attestation_not_consulted",
    );
  });

  it("the order of the attestations does not matter", async () => {
    const { fx, trust, attA, attB } = await rotated();
    const r = await run(fx, trust, { many: [attB, attA] });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used.map((u) => [u.index, u.links])).toEqual([
      [0, [1]],
      [1, [0]],
    ]);
  });

  it("the singular and plural fields combine", async () => {
    const { fx, trust, attA, attB } = await rotated();
    const r = await run(fx, trust, { one: attA, many: [attB] });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used).toHaveLength(2);
  });

  it("fails closed when one certificate has no attestation", async () => {
    const { fx, trust, attA } = await rotated();
    const r = await run(fx, trust, { many: [attA] });
    expect(r.ok).toBe(false);
    expect(r.failedLink).toBe(1);
    expect(r.reason).toMatch(/^ks256_/);
    expect(r.diagnostics.map((d) => d.code)).toContain("ks256_root_failure");
    // Never silently ignored, even on a failing run.
    expect(r.ks256Attestations?.used.map((u) => u.index)).toEqual([0]);
    // ... but a failed run claims no attested block in the singular shape.
    expect(r.ks256Attestation).toBeUndefined();
  });

  it("the singular field alone cannot cover both certificates", async () => {
    const { fx, trust, attB } = await rotated();
    const r = await run(fx, trust, { one: attB });
    expect(r.ok).toBe(false);
    expect(r.failedLink).toBe(0);
  });

  it("reports an attestation that matches no certificate as unused, with the reason", async () => {
    const { fx, trust, attA, attB } = await rotated();
    const stray = encodedAttestationFor(fx, {
      digest: new Uint8Array(32).fill(9),
      signatureHash: new Uint8Array(32).fill(8),
    });
    const r = await run(fx, trust, { many: [attA, stray, attB] });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used.map((u) => u.index)).toEqual([0, 2]);
    expect(r.ks256Attestations?.unused).toEqual([
      {
        index: 1,
        digest: `0x${"09".repeat(32)}`,
        reason: "no_matching_certificate",
      },
    ]);
    const note = r.diagnostics.find(
      (d) => d.code === "ks256_attestation_not_consulted",
    );
    expect(note?.message).toMatch(/#1/);
    expect(note?.message).toMatch(/never silently ignored/);
    // Some attestations carried the run: no "not needed" / ecrecover wording.
    expect(note?.message).not.toMatch(/ecrecover|every link verified without/);
    expect(r.questions.sealing.note).toMatch(/block 1234 on chain 84532/);
  });

  it("an attestation for a certificate that verified without it is not_needed", async () => {
    // EOA-rooted chain: ecrecover verifies the certificate by itself.
    const fx = await fixture();
    const r = await run(
      fx,
      {
        root: "checkpoint-chain",
        checkpoints: [
          await (await import("./ks256-fixture.js")).buildKs256Checkpoint(fx),
        ],
        genesis: fx.genesis,
      },
      { many: [encodedAttestationFor(fx)] },
    );
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used).toEqual([]);
    expect(r.ks256Attestations?.unused.map((u) => u.reason)).toEqual([
      "not_needed",
    ]);
    expect(r.ks256Attestation).toBeUndefined();
  });

  it("a duplicate attestation for a certificate is reported unused: duplicate", async () => {
    const { fx, trust, attA, attB } = await rotated();
    const r = await run(fx, trust, { many: [attA, attA, attB] });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used.map((u) => u.index)).toEqual([0, 2]);
    expect(r.ks256Attestations?.unused).toMatchObject([
      { index: 1, reason: "duplicate" },
    ]);
  });

  it("an attestation tried for a certificate and refused is listed as rejected", async () => {
    const { fx, trust, a } = await rotated();
    const wrongChain = encodedAttestationFor(fx, {
      digest: a.certDigest,
      signatureHash: a.certSignatureHash,
      chainId: 1n,
    });
    const r = await run(fx, trust, { many: [wrongChain] });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("ks256_attestation_chain_mismatch");
    expect(r.ks256Attestations?.rejected).toMatchObject([
      { index: 0, links: [0] },
    ]);
    expect(r.ks256Attestations?.used).toEqual([]);
  });

  it("malformed attestation bytes name the entry", async () => {
    const { fx, trust, attA } = await rotated();
    const r = await run(fx, trust, {
      many: [attA, new Uint8Array([1, 2, 3])],
    });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("parse");
    expect(r.reason).toMatch(
      /ks256Attestation is not a valid attestation .*entry 1/,
    );
  });
});

describe("genesis root: several attestations", () => {
  const trust = (fx: Ks256Fixture): TrustRoot => ({
    root: "genesis",
    genesis: fx.genesis,
  });

  it("uses the attestation made for the certificate and reports the others", async () => {
    const fx = await fixture({ contractRoot: true });
    const stray = encodeKs256Attestation(
      attestationFor(fx, { digest: new Uint8Array(32).fill(9) }),
    );
    const r = await run(fx, trust(fx), {
      many: [stray, encodedAttestationFor(fx)],
    });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used.map((u) => u.index)).toEqual([1]);
    expect(r.ks256Attestations?.unused).toMatchObject([
      { index: 0, reason: "no_matching_certificate" },
    ]);
  });

  it("without a matching attestation the contract root fails and every one is reported unused", async () => {
    const fx = await fixture({ contractRoot: true });
    const stray = encodeKs256Attestation(
      attestationFor(fx, { digest: new Uint8Array(32).fill(9) }),
    );
    const r = await run(fx, trust(fx), { many: [stray] });
    expect(r.ok).toBe(false);
    expect(r.ks256Attestations?.unused).toMatchObject([
      { index: 0, reason: "no_matching_certificate" },
    ]);
    expect(r.ks256Attestations?.rejected).toEqual([]);
  });

  it("an attestation made for the certificate but refused (wrong chain) is rejected, not unmatched", async () => {
    const fx = await fixture({ contractRoot: true });
    const wrongChain = encodedAttestationFor(fx, { chainId: 1n });
    const r = await run(fx, trust(fx), { many: [wrongChain] });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("ks256_attestation_chain_mismatch");
    expect(r.ks256Attestations?.rejected).toMatchObject([{ index: 0 }]);
    expect(r.ks256Attestations?.unused).toEqual([]);
    // A failed run claims no attested block.
    expect(r.ks256Attestation).toBeUndefined();
  });

  it("a refused attestation alongside the one that carries a passing run is still rejected", async () => {
    const fx = await fixture({ contractRoot: true });
    const wrongChain = encodedAttestationFor(fx, { chainId: 1n });
    const r = await run(fx, trust(fx), {
      many: [wrongChain, encodedAttestationFor(fx)],
    });
    expect(r.ok).toBe(true);
    expect(r.ks256Attestations?.used.map((u) => u.index)).toEqual([1]);
    expect(r.ks256Attestations?.rejected.map((u) => u.index)).toEqual([0]);
  });
});

describe("a receipt's attached payload (D10.2)", () => {
  /** The fixture receipt with a peak ATTACHED as the COSE payload. */
  function withAttachedPeak(fx: Ks256Fixture, peak: Uint8Array): Uint8Array {
    const tagged = decodeCborDeterministic(fx.receipt) as CborTag;
    const cose = [...(tagged.value as unknown[])];
    cose[2] = peak;
    return encodeCborDeterministic(new CborTag(18, cose));
  }

  /**
   * Forestrie receipts carry no payload (-01, ADR-0072 D10.2): the peak is
   * always recomputed from the leaf and the path, and an attached one, right
   * or forged, is refused rather than read. That closes the old attached-peak
   * hole at every root, the accumulator roots included.
   */
  it("is refused at every root, whether the peak is right or forged", async () => {
    const fx = await fixture();
    const root = await newEs256Root();
    const t = leafUnixSeconds(fx);
    const cert = await buildEs256Cert(root, fx, {
      mmrStart: 0n,
      mmrEnd: 65535n,
      issuedAt: t - 60,
      expiresAt: t + 3600,
    });
    const roots: TrustRoot[] = [
      { root: "genesis", genesis: fx.genesis },
      {
        root: "known-accumulator",
        accumulator: snapshotOverPeaks([fx.peak], 3n),
      },
      {
        root: "checkpoint-chain",
        checkpoints: [await coveringLink(fx, cert)],
        keyXy: root.keyXy,
      },
    ];
    for (const trust of roots) {
      // Control: without the attached payload the receipt is judged on its
      // own merits, which never fails at the parse stage.
      expect((await run(fx, trust)).stage, trust.root).not.toBe("parse");
      for (const peak of [fx.peak, new Uint8Array(32).fill(0x77)]) {
        const r = await run(
          fx,
          trust,
          {},
          STATEMENT,
          withAttachedPeak(fx, peak),
        );
        expect(r.ok, trust.root).toBe(false);
        expect(r.stage, trust.root).toBe("parse");
        expect(r.reason, trust.root).toBe("receipt_malformed");
      }
    }
  });

  it("a different statement reaches a different peak, which no root anchors", async () => {
    const fx = await fixture();
    const other = buildStatement(new TextEncoder().encode("a different one"));
    const r = await run(
      fx,
      {
        root: "known-accumulator",
        accumulator: snapshotOverPeaks([fx.peak], 3n),
      },
      {},
      other,
    );
    expect(r.ok).toBe(false);
    expect(r.anchor?.anchored).toBe(false);
    expect(r.reason).toBe("peak_not_in_known_accumulator");
  });
});

describe("known-accumulator over a run-time anchored statement receipt", () => {
  it("passes against an accumulator that holds the peak, and reports its position", async () => {
    const fx = await fixture();
    const r = await verifyReceipt({
      receipt: fx.receipt,
      statement: STATEMENT,
      trust: {
        root: "known-accumulator",
        accumulator: snapshotOverPeaks([fx.peak], 3n),
      },
    });
    expect(r.ok).toBe(true);
    expect(r.anchor).toMatchObject({
      anchored: true,
      anchoredSize: "3",
      peakCount: 1,
      matchedPeak: 0,
    });
  });

  it("fails when the accumulator holds a different peak", async () => {
    const fx = await fixture();
    const snap = decodeKnownAccumulator(
      snapshotOverPeaks([new Uint8Array(32).fill(0x31)], 3n),
    );
    const r = await verifyReceipt({
      receipt: fx.receipt,
      statement: STATEMENT,
      trust: {
        root: "known-accumulator",
        accumulator: encodeKnownAccumulator(snap),
      },
    });
    expect(r.ok).toBe(false);
    expect(r.anchor?.anchored).toBe(false);
  });
});

describe("checkpoint-chain: typed mappings", () => {
  async function chain() {
    const fx = await fixture();
    const root = await newEs256Root();
    const t = leafUnixSeconds(fx);
    const cert = await buildEs256Cert(root, fx, {
      mmrStart: 0n,
      mmrEnd: 65535n,
      issuedAt: t - 60,
      expiresAt: t + 3600,
    });
    return { fx, root, cert };
  }

  it("a garbled receipt under a valid chain is a parse failure", async () => {
    const { fx, root, cert } = await chain();
    const r = await run(
      fx,
      {
        root: "checkpoint-chain",
        checkpoints: [await coveringLink(fx, cert)],
        keyXy: root.keyXy,
      },
      {},
      STATEMENT,
      new Uint8Array([1, 2, 3]),
    );
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("parse");
    expect(r.reason).toBe("receipt_malformed");
  });

  it("a match on a non-zero peak reports that peak's index", async () => {
    const { fx, root, cert } = await chain();
    // A receipt for the leaf at node 3 of a size-4 MMR (peaks: node 2, node 3):
    // empty path, so the leaf value IS the peak, and it is peak position 1.
    const leafIdx = 3n;
    const entryDigest = await statementEntryDigest(STATEMENT);
    const receipt = encodeInclusionReceipt({
      protectedHeader: RECEIPT_PROTECTED_HEADER,
      extras: new Map(),
      proofs: [
        {
          mmrIndex: leafIdx,
          path: [],
          tsLeafData: encodeTsLeafData(FIXTURE_IDTIMESTAMP),
        },
      ],
      signature: new Uint8Array(64),
    });
    const leafHash = await leafAt(leafIdx, FIXTURE_IDTIMESTAMP, entryDigest);
    const node2 = new Uint8Array(32).fill(0x55);
    const link = await buildLink(
      fx,
      cert,
      4n,
      [0n, 4n, [], [node2, leafHash]],
      [node2, leafHash],
    );
    const r = await verifyReceipt({
      receipt,
      statement: STATEMENT,
      trust: {
        root: "checkpoint-chain",
        checkpoints: [link],
        keyXy: root.keyXy,
      },
    });
    expect(r.ok).toBe(true);
    expect(r.anchor).toMatchObject({ matchedPeak: 1, peakCount: 2 });
  });
});

describe("recomputeReceiptPeak reads the position and time from the receipt", () => {
  it("returns the peak, the node index and the idtimestamp the receipt holds", async () => {
    const fx = await fixture();
    const out = await recomputeReceiptPeak({
      receiptCbor: fx.receipt,
      entryDigest: fx.entryDigest,
    });
    expect(out.peak).toEqual(fx.peak);
    expect(out.leafIndex).toBe(1n);
    expect(out.idtimestamp).toBe(FIXTURE_IDTIMESTAMP);
  });

  it("a different entry-digest reaches a different peak", async () => {
    const fx = await fixture();
    const out = await recomputeReceiptPeak({
      receiptCbor: fx.receipt,
      entryDigest: new Uint8Array(32).fill(0x09),
    });
    expect(out.peak).not.toEqual(fx.peak);
  });
});
