/**
 * `verifyReceipt` for a Signed Statement in the draft -01 form (protocol
 * ADR-0072): the leaf commits the statement's entry-digest (D2), the
 * idtimestamp and MMR index are read from the receipt (D1), and an entry's
 * unprotected header is not committed (D4, ADR-0077). Receipts are built at
 * run time (`receipt-01.ts`).
 */
import { describe, expect, it } from "vitest";
import { statementEntryDigest } from "@forestrie/receipt-verify";
import { verifyReceipt, type TrustRoot } from "../../src/core/index.js";
import {
  buildStatement,
  generateP256KeyPair,
  publicKeyXy,
  signedReceipt,
  twoLeafLog,
} from "./receipt-01.js";
import { tamperIdtimestamp } from "./tamper.js";

const PAYLOAD = new TextEncoder().encode("a statement");

async function setup() {
  const pair = await generateP256KeyPair();
  const statement = buildStatement(PAYLOAD);
  const log = await twoLeafLog(await statementEntryDigest(statement));
  const receipt = await signedReceipt({ signer: pair.privateKey, log });
  const trust: TrustRoot = {
    root: "known-log-key",
    keyXy: await publicKeyXy(pair.publicKey),
  };
  return { statement, receipt, trust };
}

describe("verifyReceipt — a Signed Statement and its -01 receipt", () => {
  it("verifies with no entry id: position and time come from the receipt", async () => {
    const { statement, receipt, trust } = await setup();
    const r = await verifyReceipt({ receipt, statement, trust });
    expect(r.ok).toBe(true);
    expect(r.stage).toBe("binding");
    // The verdict names what the leaf commits (the entry-digest, D2), not
    // the whole statement, and says the unprotected header is ignored (D4).
    expect(r.questions.attribution.note).toContain("entry-digest");
    expect(r.questions.attribution.note).toContain("unprotected header");
    expect(r.questions.attribution.note).toContain("signature");
  });

  it("the tag on the statement does not change its entry-digest (D2)", async () => {
    const { receipt, trust } = await setup();
    const untagged = buildStatement(PAYLOAD, { tagged: false });
    const r = await verifyReceipt({ receipt, statement: untagged, trust });
    expect(r.ok).toBe(true);
  });

  it("an unprotected header on the entry is ignored: receipts at 394 and retired labels leave the digest alone (V45)", async () => {
    const { receipt, trust } = await setup();
    const decorated = buildStatement(PAYLOAD, {
      unprotected: new Map<number, unknown>([
        [394, [new Uint8Array(40).fill(1)]],
        [-65800, new Uint8Array([1, 2, 3])],
        [-65801, new Uint8Array([4, 5, 6])],
      ]),
    });
    const r = await verifyReceipt({ receipt, statement: decorated, trust });
    expect(r.ok).toBe(true);
  });

  it("a different statement is a different leaf: signature stage, indistinguishable from a bad signature", async () => {
    const { receipt, trust } = await setup();
    const other = buildStatement(new TextEncoder().encode("another"));
    const r = await verifyReceipt({ receipt, statement: other, trust });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("signature");
  });

  it("an idtimestamp altered in the receipt's ts-leaf-data moves the leaf", async () => {
    const { statement, receipt, trust } = await setup();
    const r = await verifyReceipt({
      receipt: tamperIdtimestamp(receipt),
      statement,
      trust,
    });
    expect(r.ok).toBe(false);
    expect(r.stage).toBe("signature");
  });

  it("bytes that are not a Signed Statement envelope are refused at the binding stage with the envelope's reason", async () => {
    const { receipt, trust } = await setup();
    for (const root of [
      trust,
      {
        root: "known-accumulator",
        accumulator: new Uint8Array([1]),
      } as TrustRoot,
    ]) {
      const r = await verifyReceipt({
        receipt,
        statement: new TextEncoder().encode("not cbor at all"),
        trust: root,
      });
      expect(r.ok, root.root).toBe(false);
      expect(r.stage, root.root).toBe("binding");
      expect(r.reason, root.root).toMatch(/^envelope_|^protected_header_/);
      // Nothing before the binding stage ran, so none of it reads "ok", and
      // the refusal is an attribution fault, not a sealing one.
      expect(
        r.stages.map((row) => [row.stage, row.status]),
        root.root,
      ).toEqual([
        ["parse", "skipped"],
        ["signature", "skipped"],
        ["inclusion", "skipped"],
        ["binding", "failed"],
      ]);
      expect(r.questions.sealing.status, root.root).toBe(
        "not_answered_by_this_root",
      );
      expect(r.questions.attribution.status, root.root).toBe("failed");
      expect(r.questions.attribution.note, root.root).toContain("envelope");
      // No peak was computed, so split-view has nothing to report.
      expect(r.questions["split-view"].status, root.root).toBe(
        "not_answered_by_this_root",
      );
      expect(
        r.diagnostics.map((d) => d.code),
        root.root,
      ).not.toContain("detached_payload_stage_collapse");
    }
  });
});
