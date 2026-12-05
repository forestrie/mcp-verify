/**
 * The MMR peak a receipt's inclusion path reaches for an entry the caller
 * holds.
 *
 * This is the value everything at the accumulator roots turns on: it is what
 * gets compared against an accumulator you trust, and, because a receipt's
 * payload is detached, it is also what the COSE signature covers. That is
 * why the stages collapse at the signature roots: you cannot check the
 * signature without first computing this, and you cannot tell a bad path
 * from a bad signature when the only evidence is that the check failed.
 *
 * `@forestrie/receipt-verify` owns the arithmetic (`includedPeak`: the
 * leaf from the caller's entry-digest and the receipt's ts-leaf-data, then
 * the checked walk). This file only exposes the peak, because
 * `verifyReceiptOfflineAgainstKnownAccumulator` answers "is the peak in this
 * accumulator" without saying WHICH peak matched, a number the anchor report
 * has to carry.
 */
import {
  decodeInclusionReceipt,
  includedPeak,
} from "@forestrie/receipt-verify";

export type RecomputedPeak = {
  peak: Uint8Array;
  /** The leaf's MMR index, which is also what bounds snapshot coverage. */
  leafIndex: bigint;
  /** The idtimestamp the receipt's ts-leaf-data carries (ADR-0072 D1). */
  idtimestamp: bigint;
};

/**
 * Recompute the peak the receipt's inclusion path commits to.
 *
 * `entryDigest` is the entry's entry-digest, computed from the entry the
 * caller holds (`statementEntryDigest` for a statement, the grant's inner
 * hash for a grant; ADR-0072 D2, D3). The idtimestamp comes from the
 * receipt, never from the caller (D1).
 *
 * @throws {ReceiptRefusal} when the receipt does not decode or its proof is
 * not a valid -01 inclusion proof; callers that need a verdict rather than
 * an exception let `verifyReceiptOfflineAgainstKnownAccumulator` produce it.
 */
export async function recomputeReceiptPeak(input: {
  receiptCbor: Uint8Array;
  entryDigest: Uint8Array;
}): Promise<RecomputedPeak> {
  const receipt = decodeInclusionReceipt(input.receiptCbor);
  const included = await includedPeak(receipt, input.entryDigest);
  return {
    peak: included.peak,
    leafIndex: included.mmrIndex,
    idtimestamp: included.idtimestamp,
  };
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return x === 0;
}
