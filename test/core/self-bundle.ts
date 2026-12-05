/**
 * A self-registration bundle (`SelfBundle`), built at RUN TIME.
 *
 * The -00 bundle this suite used to freeze was a real capture from lane A,
 * and the draft -01 receipt (protocol ADR-0072) cannot be recaptured until a
 * lane runs -01. So the bundle is generated per call like `ks256-fixture.ts`:
 * a fresh P-256 log key signs a statement whose attached payload is
 * `provenance.json`, and a two-leaf log proves the statement's entry-digest
 * (D2) under that same key, the known-log-key root the bundle names. Tamper
 * variants are made in-test from these bytes, never committed.
 */
import { readFileSync } from "node:fs";
import { encodeCborDeterministic } from "@forestrie/encoding";
import { statementEntryDigest } from "@forestrie/receipt-verify";
import type { SelfBundle } from "../../src/core/index.js";
import {
  generateP256KeyPair,
  publicKeyXy,
  signedReceipt,
  twoLeafLog,
} from "./receipt-01.js";

export const SELF_PROVENANCE = {
  name: "@forestrie/mcp-verify",
  version: "9.9.9",
  gitCommit: "0123456789abcdef0123456789abcdef01234567",
  builtAt: "2026-12-05T00:00:00.000Z",
};

/** The signed statement: ES256 over `provenanceJson`, attached payload. */
async function signStatement(
  key: CryptoKey,
  provenanceJson: Uint8Array,
): Promise<Uint8Array> {
  const protectedHeader = encodeCborDeterministic(
    new Map<number, unknown>([
      [1, -7],
      [4, new TextEncoder().encode("self-test")],
    ]),
  );
  // Sig_structure: ["Signature1", protected, external_aad, payload]
  const toBeSigned = encodeCborDeterministic([
    "Signature1",
    protectedHeader,
    new Uint8Array(0),
    provenanceJson,
  ]);
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toBeSigned as BufferSource,
    ),
  );
  const body = encodeCborDeterministic([
    protectedHeader,
    new Map<number, unknown>(),
    provenanceJson,
    signature,
  ]);
  const tagged = new Uint8Array(body.length + 1);
  tagged[0] = 0xd2;
  tagged.set(body, 1);
  return tagged;
}

/** A fresh bundle; each call has its own key, so tampering one affects no other. */
export async function buildSelfBundle(): Promise<SelfBundle> {
  const pair = await generateP256KeyPair();
  const provenanceJson = new TextEncoder().encode(
    JSON.stringify(SELF_PROVENANCE),
  );
  const statementCose = await signStatement(pair.privateKey, provenanceJson);
  const log = await twoLeafLog(await statementEntryDigest(statementCose));
  return {
    provenanceJson,
    statementCose,
    receipt: await signedReceipt({ signer: pair.privateKey, log }),
    // A valid forest genesis whose root is not this log's key, as in a real
    // bundle where the log is a grandchild of the forest root.
    genesis: new Uint8Array(
      readFileSync(
        new URL("../../fixtures/golden/grant-genesis.cbor", import.meta.url),
      ),
    ),
    logKeyXy: await publicKeyXy(pair.publicKey),
  };
}
