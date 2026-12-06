/**
 * `decodeReceipt` over the frozen golden receipt. Everything on the Forestrie
 * wire is CBOR, and this is the tool that makes it readable — so the shape it
 * produces is a contract for anyone rendering a receipt in a transcript.
 */
import { describe, expect, it } from "vitest";
import {
  ALG_NAMES,
  DecodeReceiptError,
  HEADER_LABELS,
  decodeReceipt,
  headerLabelInfo,
} from "../../src/core/index.js";
import { readFixture } from "../../src/node/fixtures.js";

const RECEIPT = readFixture("golden/grant-receipt.cbor");

describe("decodeReceipt — the golden grant receipt", () => {
  const d = decodeReceipt(RECEIPT);

  it("reports the envelope", () => {
    expect(d.byteLength).toBe(RECEIPT.byteLength);
    // A -01 receipt of inclusion is tag 18 (initial byte 0xd2).
    expect(d.tag).toBe(18);
  });

  it("names the protected header's algorithm", () => {
    expect(d.protected.alg).toEqual({
      value: -7,
      name: "ES256 (ECDSA P-256 + SHA-256)",
    });
    expect(d.protected.entries).toEqual([
      { label: 1, name: "alg", note: null, value: -7 },
      {
        label: 395,
        name: "verifiable data structure",
        note: "COSE receipts (draft)",
        value: 3,
      },
    ]);
    expect(d.protected.vds).toEqual({
      value: 3,
      name: "MMR profile (draft-ietf-scitt-receipts-mmr-profile-01, codepoint requested)",
    });
    expect(d.protected.kid).toBeNull();
    expect(d.protected.cwtClaims).toBeNull();
  });

  it("leaves the proofs to `inclusion`, and has no delegation on a root-signed receipt", () => {
    expect(d.unprotected.entries).toEqual([]);
    expect(d.unprotected.delegation).toBeNull();
    expect(d.unprotected.peakReceipts).toBeNull();
  });

  it("says the payload is detached", () => {
    expect(d.payload).toEqual({ detached: true });
  });

  it("renders the inclusion proof and its ts-leaf-data", () => {
    expect(d.inclusion.proofCount).toBe(1);
    expect(d.inclusion.mmrIndex).toBe("1");
    expect(d.inclusion.pathLength).toBe(1);
    expect(d.inclusion.path).toHaveLength(1);
    expect(d.inclusion.path[0]).toMatch(/^[0-9a-f]{64}$/);
    // ts-leaf-data is 0x01 || idtimestamp (ADR-0072 D1); the golden grant's
    // idtimestamp is 0x0202020202020202.
    expect(d.inclusion.tsLeafData).toEqual({
      hex: "010202020202020202",
      version: 1,
      idtimestamp: BigInt("0x0202020202020202").toString(10),
    });
  });

  it("renders the signature as hex of the right length for ES256", () => {
    expect(d.signature.byteLength).toBe(64);
    expect(d.signature.hex).toMatch(/^[0-9a-f]{128}$/);
  });

  it("is JSON-serialisable — bytes never leak as objects", () => {
    const round = JSON.parse(JSON.stringify(d)) as typeof d;
    expect(round).toEqual(d);
  });
});

describe("decodeReceipt — failures name the stage that rejected the input", () => {
  it("empty input", () => {
    expect(() => decodeReceipt(new Uint8Array())).toThrow(DecodeReceiptError);
    try {
      decodeReceipt(new Uint8Array());
    } catch (err) {
      expect((err as DecodeReceiptError).stage).toBe("input");
    }
  });

  it("garbage", () => {
    expect(() => decodeReceipt(new Uint8Array([1, 2, 3]))).toThrow(
      DecodeReceiptError,
    );
  });

  it("truncation", () => {
    expect(() =>
      decodeReceipt(RECEIPT.slice(0, Math.floor(RECEIPT.length / 2))),
    ).toThrow(DecodeReceiptError);
  });

  /**
   * A checkpoint is an untagged COSE_Sign1 carrying a consistency proof at
   * header 396 key -2, not tag 18 and an inclusion proof at key -1, so
   * `decodeInclusionReceipt` rejects it. Honest: this is a receipt decoder,
   * and saying so beats rendering half a checkpoint.
   */
  it("a checkpoint is refused, at the envelope", () => {
    const sth = readFixture("golden/burial/sth-0000.cbor");
    try {
      decodeReceipt(sth);
      expect.unreachable("expected a checkpoint to be refused");
    } catch (err) {
      expect(err).toBeInstanceOf(DecodeReceiptError);
      expect((err as DecodeReceiptError).stage).toBe("cose-sign1");
      expect((err as DecodeReceiptError).message).toMatch(/not tag 18/);
    }
  });
});

/**
 * Regression guard: delegating decode_receipt's
 * rendering to `@forestrie/forestrie-cli`'s published decoder was tried
 * twice and reverted twice.
 *
 * Against `0.8.0` the CLI's label registry did not carry these two forestrie
 * private-use codepoints at all, so a signer legitimately using WebAuthn
 * delegation, or a session-key endorsement, would have had their entry's
 * `name` silently turn into `null`. These two tests were written then, to
 * make that a red gate rather than a review catch.
 *
 * Against `0.8.1` — which added both codepoints (forestrie-cli#54) — they
 * went red anyway, and correctly: the CLI names them with different text
 * (`ALG_NAMES[-65800]` gains a "delegation proofs and certificates only"
 * clause; `HEADER_LABELS[-65801].note` becomes a "forestrie TBD2: …"
 * sentence, though its `name` agrees). Both strings are rendered output —
 * `note` reaches `DecodedHeaderEntry.note`, the alg string reaches
 * `alg.name` — so adopting them is a change to what the tool prints.
 *
 * **Do not loosen these to make a delegation pass.** If they go red under a
 * future CLI version, that is the signal working: the two tables disagree
 * about rendered output, and the fix is to settle the wording in the
 * registry and adopt it deliberately, not to weaken the expectation here.
 *
 * No fixture in this repo's suite carries either codepoint (golden and burial predate WebAuthn delegation and session-key
 * endorsement), which is exactly why these assert against the label tables
 * `decodeReceipt` renders from rather than through a receipt.
 *
 * The strings are the registry's Display name column, which is normative
 * for rendered output; forestrie-cli's `decode-receipt-labels.ts` is to
 * carry the same text (its change lands first, FOR-755).
 *
 * Authoritative source:
 * https://github.com/forestrie/protocol/blob/main/spec/label-registry.md
 */
describe("decodeReceipt's label registry — codepoints without a golden fixture", () => {
  it("names algorithm -65800 (ALG_ES256_WEBAUTHN, WebAuthn delegation)", () => {
    expect(ALG_NAMES.get(-65800)).toBe(
      "ES256-WebAuthn (forestrie private-use; delegation proofs, certificates and session-key endorsements, never checkpoint-signing)",
    );
  });

  it("names header label -65801 as the retired session-key endorsement", () => {
    expect(HEADER_LABELS.get(-65801)).toEqual({
      name: "session key endorsement (retired)",
      note: "forestrie private-use",
    });
    // headerLabelInfo() is the actual lookup a header entry's rendering
    // goes through; assert through it too, not just the underlying map.
    expect(headerLabelInfo(-65801)).toEqual({
      name: "session key endorsement (retired)",
      note: "forestrie private-use",
    });
  });

  it("names the -01 labels: receipts at 394, kcwt at 13, -65537 retired", () => {
    expect(headerLabelInfo(394)).toEqual({
      name: "receipts",
      note: "RFC 9942",
    });
    expect(headerLabelInfo(13)?.name).toBe("kcwt");
    expect(headerLabelInfo(-65537)?.name).toBe("idtimestamp (retired)");
    expect(headerLabelInfo(-65800)?.name).toBe("WebAuthn assertion envelope");
  });
});
