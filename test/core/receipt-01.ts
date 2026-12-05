/**
 * Building draft -01 receipts of inclusion at run time (protocol ADR-0072
 * D1, D2, D3, D9, D10). Nothing here is committed evidence: keys and
 * signatures are fresh per call, exactly as `ks256-fixture.ts` builds its
 * KS256 receipts. The shapes follow canopy's receipt-verify test helpers
 * (`inclusion-receipt-fixture.ts`).
 *
 * A two-leaf log: a filler entry at node 0 and the entry under test at node
 * 1, whose one-element path reaches the peak at node 2.
 */
import {
  COSE_LABEL_VDS,
  VDS_MMR_CONSISTENCY,
  encodeCborDeterministic,
  encodeSigStructure,
} from "@forestrie/encoding";
import { includedRootChecked, leafValue } from "@forestrie/merklelog";
import type { Hasher } from "@forestrie/merklelog";
import {
  encodeInclusionReceipt,
  encodeTsLeafData,
} from "@forestrie/receipt-verify";
import { normalizeEs256SignatureLowS } from "@forestrie/delegation-cose";

/** A `Hasher` over WebCrypto (merklelog's sync hasher is node-only). */
export class SubtleHasher implements Hasher {
  #chunks: Uint8Array[] = [];
  reset(): void {
    this.#chunks = [];
  }
  update(data: Uint8Array): void {
    this.#chunks.push(data);
  }
  async digest(): Promise<Uint8Array> {
    let total = 0;
    for (const c of this.#chunks) total += c.length;
    const joined = new Uint8Array(total);
    let at = 0;
    for (const c of this.#chunks) {
      joined.set(c, at);
      at += c.length;
    }
    return new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  }
}

/** `{1: -7, 395: 3}`: a receipt of inclusion's protected header. */
export const RECEIPT_PROTECTED_HEADER = encodeCborDeterministic(
  new Map<number, unknown>([
    [1, -7],
    [COSE_LABEL_VDS, VDS_MMR_CONSISTENCY],
  ]),
);

export const FIXTURE_IDTIMESTAMP = 0x0202020202020202n;
const FILLER_IDTIMESTAMP = 0x0101010101010101n;
const FILLER_ENTRY_DIGEST = new Uint8Array(32).fill(0xaa);

/** The -01 leaf at `mmrIndex` (D1). */
export async function leafAt(
  mmrIndex: bigint,
  idtimestamp: bigint,
  entryDigest: Uint8Array,
): Promise<Uint8Array> {
  return leafValue(
    new SubtleHasher(),
    mmrIndex,
    encodeTsLeafData(idtimestamp),
    entryDigest,
  );
}

/** The peak `path` reaches from `node` at `mmrIndex`. */
export async function peakOf(
  mmrIndex: bigint,
  node: Uint8Array,
  path: Uint8Array[],
): Promise<Uint8Array> {
  return includedRootChecked(new SubtleHasher(), mmrIndex, node, path);
}

/** A low-s ES256 signature over `peak` as the detached payload. */
export async function signPeak(
  privateKey: CryptoKey,
  peak: Uint8Array,
  protectedHeader: Uint8Array = RECEIPT_PROTECTED_HEADER,
): Promise<Uint8Array> {
  const toSign = encodeSigStructure(protectedHeader, new Uint8Array(0), peak);
  return normalizeEs256SignatureLowS(
    new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        toSign as BufferSource,
      ),
    ),
  );
}

export type TwoLeafLog = {
  mmrIndex: bigint;
  idtimestamp: bigint;
  leaf: Uint8Array;
  path: Uint8Array[];
  peak: Uint8Array;
  /** The MMR size whose accumulator is `[peak]`: node 2, so size 3. */
  size: bigint;
};

export async function twoLeafLog(
  entryDigest: Uint8Array,
  idtimestamp: bigint = FIXTURE_IDTIMESTAMP,
): Promise<TwoLeafLog> {
  const filler = await leafAt(0n, FILLER_IDTIMESTAMP, FILLER_ENTRY_DIGEST);
  const leaf = await leafAt(1n, idtimestamp, entryDigest);
  const path = [filler];
  return {
    mmrIndex: 1n,
    idtimestamp,
    leaf,
    path,
    peak: await peakOf(1n, leaf, path),
    size: 3n,
  };
}

/** A signed receipt of inclusion with one proof for `log`. */
export async function signedReceipt(opts: {
  signer: CryptoKey;
  log: TwoLeafLog;
  extras?: Map<number, unknown>;
}): Promise<Uint8Array> {
  return encodeInclusionReceipt({
    protectedHeader: RECEIPT_PROTECTED_HEADER,
    extras: opts.extras ?? new Map(),
    proofs: [
      {
        mmrIndex: opts.log.mmrIndex,
        path: opts.log.path,
        tsLeafData: encodeTsLeafData(opts.log.idtimestamp),
      },
    ],
    signature: await signPeak(opts.signer, opts.log.peak),
  });
}

export async function generateP256KeyPair(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
}

/** Raw 64-byte x‖y of a P-256 public key. */
export async function publicKeyXy(key: CryptoKey): Promise<Uint8Array> {
  const raw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", key)) as ArrayBuffer,
  );
  return raw.slice(1);
}

/**
 * A Signed Statement the -01 envelope admits (ADR-0072 D2): a COSE_Sign1,
 * protected `{1: -7, 4: kid}`, an empty unprotected header, an attached
 * payload and a 64-byte signature. The signature is a placeholder: the
 * entry-digest commits the envelope's bytes, not their validity, and these
 * tests never verify the statement's own signature.
 */
export function buildStatement(
  payload: Uint8Array,
  opts: { tagged?: boolean; unprotected?: Map<number, unknown> } = {},
): Uint8Array {
  const protectedHeader = encodeCborDeterministic(
    new Map<number, unknown>([
      [1, -7],
      [4, new Uint8Array([0x6b, 0x69, 0x64])],
    ]),
  );
  const body = encodeCborDeterministic([
    protectedHeader,
    opts.unprotected ?? new Map<number, unknown>(),
    payload,
    new Uint8Array(64).fill(0x5a),
  ]);
  if (opts.tagged === false) return body;
  const out = new Uint8Array(body.length + 1);
  out[0] = 0xd2;
  out.set(body, 1);
  return out;
}
