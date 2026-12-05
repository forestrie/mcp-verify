/**
 * Grant receipt verification, all four roots. Mirrors `forestrie verify-grant`.
 *
 * Two verify functions rather than one with a union, because the entry-digest
 * differs: a statement's is D2's data-hash of the strict envelope, a grant's
 * is the inner hash of its packed fields (protocol ADR-0072 D3). The
 * `forestrie` CLI makes the same split, as `verify` and `verify-grant`.
 *
 * Under the known-accumulator root the two differ only in the entry-digest.
 * `@forestrie/receipt-verify` has one
 * `verifyReceiptOfflineAgainstKnownAccumulator` for both receipt kinds, and
 * the caller supplies the entry-digest: `statementEntryDigest(statement)` for
 * a statement receipt, `grantCommitmentHashFromGrant(grant)` for a grant
 * receipt. There is no grant-specific entry point. The idtimestamp comes from
 * the receipt in every case (D1).
 */
import {
  decodeForestrieGrantCose,
  decodeTrustRootFromGenesis,
  readStatementEnvelope,
  readUnprotectedHeader,
  grantCommitmentHashFromGrant,
  grantFieldsInnerHash,
  ReceiptRefusal,
  verifyGrantReceiptOffline,
  verifyGrantReceiptOfflineWithKeys,
  type Ks256Attestation,
  type ReceiptVerifyResult,
  type RootVerifyKey,
} from "@forestrie/receipt-verify";
import { decodeGrantPayload, type Grant } from "@forestrie/encoding";
import type { VerifyResult } from "./result.js";
import type { TrustRoot } from "./root.js";
import {
  assembleResult,
  attestationInputs,
  attestationOutcome,
  importKnownLogKey,
  inputFailureResult,
  isDetachedPayload,
  planAttestation,
  remapKnownKeyFailure,
  resolveKnownLogKey,
  verifyAtCheckpointChain,
  verifyAtKnownAccumulator,
  VerifyInputError,
} from "./verify-shared.js";

export type VerifyGrantReceiptInput = {
  receipt: Uint8Array;
  /** Forestrie-Grant COSE Sign1, or raw grant payload CBOR. */
  committedGrant: Uint8Array;
  trust: TrustRoot;
  /**
   * Optional ERC-1271 attestation artifact (`encodeKs256Attestation` bytes)
   * for a KS256 CONTRACT root. Usable only with the `genesis` and
   * `known-log-key` roots. Fetched elsewhere; never fetched here.
   */
  ks256Attestation?: Uint8Array;
  /**
   * Several attestations, for a Safe that rotated its delegate (one
   * certificate per delegate, one attestation per certificate). Combined with
   * `ks256Attestation` when both are given. Every one is reported as used or
   * unused (with the reason) in the result.
   */
  ks256Attestations?: readonly Uint8Array[];
};

/**
 * Does the top-level CBOR item have Forestrie-Grant COSE Sign1's shape: a
 * 4-element array (head byte 0x84), tag 18 or not (`0xd2 0x84`)? A raw grant
 * payload is always a CBOR map (`grant-codec.ts`'s `encodeGrantPayload`
 * emits one), so an array of 4 can only ever be a Sign1 four-tuple, never
 * raw payload CBOR wearing COSE's clothes. Used to decide whether a
 * `decodeForestrieGrantCose` failure is real (the bytes claimed to be COSE
 * and were not valid) or just a sign the bytes were never COSE to begin with.
 *
 * The test reads the head bytes and does not decode the item. A transparent
 * grant's unprotected header is read in any key order (ADR-0072 D4,
 * ADR-0077), so a deterministic decode of the whole item would send a
 * conformant grant, whose 394 receipt follows -65538, down the raw path.
 */
function looksLikeForestrieGrantCose(bytes: Uint8Array): boolean {
  if (bytes[0] === 0x84) return true;
  return bytes[0] === 0xd2 && bytes[1] === 0x84;
}

/**
 * A transparent grant carries exactly one receipt at label 394, as a
 * one-element array of byte strings; a grant verifier refuses any other
 * count as `receipt_count` (protocol vectors). A grant with no 394 is the
 * grant as registered, the receipt supplied separately, and is accepted.
 */
function requireOneReceiptAt394(bytes: Uint8Array): void {
  const receipts = readUnprotectedHeader(readStatementEnvelope(bytes)).get(
    394,
  );
  if (receipts === undefined) return;
  if (
    !Array.isArray(receipts) ||
    receipts.length !== 1 ||
    !(receipts[0] instanceof Uint8Array)
  ) {
    throw new ReceiptRefusal(
      "receipt_count",
      `label 394 must hold exactly one receipt as a byte string, found ${
        Array.isArray(receipts) ? `${receipts.length} items` : "a non-array"
      }`,
    );
  }
}

/**
 * Decode grant bytes: Forestrie-Grant COSE Sign1 first, raw payload CBOR
 * second, the same order and the same fallback as
 * `forestrie-cli/src/lib/verify-inputs.ts:decodeGrantBytes`, so the two agree
 * on what a caller may hand them.
 *
 * A bytestring shaped like a Sign1 four-tuple is dispatched to
 * `decodeForestrieGrantCose` and stays there: if it fails (a refused
 * envelope, or `-65538` fields that are not the payload's preimage), that
 * failure is surfaced directly rather than swallowed and retried as raw
 * payload CBOR, which would only mask it behind a generic "must be a CBOR
 * map" message.
 */
async function decodeCommittedGrant(bytes: Uint8Array): Promise<Grant> {
  if (looksLikeForestrieGrantCose(bytes)) {
    try {
      const { grant } = await decodeForestrieGrantCose(bytes);
      requireOneReceiptAt394(bytes);
      return grant;
    } catch (err) {
      // A refusal is the grant's verdict, reported by the caller by reason.
      if (err instanceof ReceiptRefusal) throw err;
      throw new VerifyInputError(
        `committedGrant is a Forestrie-Grant COSE Sign1 but failed to decode: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  }
  let grant: Grant;
  try {
    grant = decodeGrantPayload(bytes);
  } catch (err) {
    throw new VerifyInputError(
      `committedGrant is neither a Forestrie-Grant COSE Sign1 nor a raw grant payload: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
  // decodeGrantPayload truncates and pads fields, so the commitment would be
  // over a canonicalised grant, not the bytes the caller gave. A raw payload
  // is the -65538 field map itself, so it takes the COSE path's width and
  // zero-high-half rules (ADR-0076 D2; log-authority-and-grants.md §2.3).
  try {
    await grantFieldsInnerHash(bytes);
  } catch (err) {
    if (err instanceof ReceiptRefusal) throw err;
    throw new VerifyInputError(
      `committedGrant is a raw grant payload but its fields are refused: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
  return grant;
}

async function rootKeysFor(trust: TrustRoot): Promise<RootVerifyKey[]> {
  const keys: RootVerifyKey[] = [];
  if (trust.root === "checkpoint-chain") {
    if (trust.keyXy !== undefined) {
      keys.push(await importKnownLogKey(trust.keyXy));
    }
    if (trust.genesis !== undefined) {
      // ES256 or KS256: passed through whole, never filtered.
      keys.push(await decodeTrustRootFromGenesis(trust.genesis));
    }
  }
  return keys;
}

export async function verifyGrantReceipt(
  input: VerifyGrantReceiptInput,
): Promise<VerifyResult> {
  const root = input.trust.root;
  const detachedPayload = isDetachedPayload(input.receipt);

  let grant: Grant;
  try {
    grant = await decodeCommittedGrant(input.committedGrant);
  } catch (err) {
    // The MCP layer validates its own inputs rather than trusting the
    // reference to fail cleanly: forestrie-cli crashes with an uncaught stack
    // trace when the committed grant is missing, even under --json.
    if (err instanceof VerifyInputError) {
      return inputFailureResult(root, "grant", err.message);
    }
    // The grant is refused by the field rules (ADR-0076) or the receipt
    // count: the receipt was never read, so only the reason is reported,
    // as the statement path reports an envelope refusal.
    if (err instanceof ReceiptRefusal) {
      return assembleResult({
        root,
        kind: "grant",
        result: { ok: false, stage: "binding", reason: err.reason },
        detachedPayload,
        detail: err.message,
      });
    }
    throw err;
  }

  try {
    const plan = planAttestation(input.trust, attestationInputs(input));
    switch (input.trust.root) {
      case "genesis": {
        const genesisCbor = input.trust.genesis;
        const call = (atts: Ks256Attestation[]) =>
          verifyGrantReceiptOffline({
            genesisCbor,
            receiptCbor: input.receipt,
            grant,
            ...(atts.length > 0 ? { ks256Attestations: atts } : {}),
          });
        const result = await call(plan.attestations);
        return assembleResult({
          root,
          kind: "grant",
          result,
          detachedPayload,
          ...(await attestationOutcome(
            plan,
            result,
            call,
            () => decodeTrustRootFromGenesis(genesisCbor),
            input.receipt,
          )),
        });
      }
      case "known-log-key": {
        const knownKey = await resolveKnownLogKey(input.trust);
        const call = async (
          atts: Ks256Attestation[],
        ): Promise<ReceiptVerifyResult> =>
          remapKnownKeyFailure(
            await verifyGrantReceiptOfflineWithKeys({
              receiptCbor: input.receipt,
              grant,
              trustKeys: [knownKey],
              ...(atts.length > 0 ? { ks256Attestations: atts } : {}),
              ...(plan.forestGenesisCbor !== undefined
                ? { forestGenesisCbor: plan.forestGenesisCbor }
                : {}),
            }),
          );
        const result = await call(plan.attestations);
        return assembleResult({
          root,
          kind: "grant",
          result,
          detachedPayload,
          ...(await attestationOutcome(
            plan,
            result,
            call,
            async () => knownKey,
            input.receipt,
          )),
        });
      }
      case "known-accumulator": {
        const { result, anchor } = await verifyAtKnownAccumulator({
          receiptCbor: input.receipt,
          entryDigest: await grantCommitmentHashFromGrant(grant),
          accumulatorBytes: input.trust.accumulator,
        });
        return assembleResult({
          root,
          kind: "grant",
          result,
          detachedPayload,
          anchor,
        });
      }
      case "checkpoint-chain": {
        const rootKeys = await rootKeysFor(input.trust);
        const chain = await verifyAtCheckpointChain({
          receiptCbor: input.receipt,
          entryDigest: await grantCommitmentHashFromGrant(grant),
          checkpoints: input.trust.checkpoints,
          rootKeys,
          attestation: plan,
        });
        return assembleResult({
          root,
          kind: "grant",
          result: chain.result,
          detachedPayload,
          ...(chain.anchor !== undefined ? { anchor: chain.anchor } : {}),
          chainStage: chain.chainStage,
          detail: chain.detail,
          failedLink: chain.failedLink,
          ks256Attestations: chain.ks256Attestations,
          attestationUnusedLabel: chain.attestationUnusedLabel,
        });
      }
    }
  } catch (err) {
    if (err instanceof VerifyInputError) {
      return inputFailureResult(root, "grant", err.message);
    }
    // The grant is refused by the field rules (ADR-0076) or the receipt
    // count: the receipt was never read, so only the reason is reported,
    // as the statement path reports an envelope refusal.
    if (err instanceof ReceiptRefusal) {
      return assembleResult({
        root,
        kind: "grant",
        result: { ok: false, stage: "binding", reason: err.reason },
        detachedPayload,
        detail: err.message,
      });
    }
    throw err;
  }
}
