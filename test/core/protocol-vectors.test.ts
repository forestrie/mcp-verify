/**
 * The protocol's -01 conformance vectors (`vectors/fixtures/mmr-profile-01.json`,
 * pinned in `test/vectors/`, see `fixtures/PROVENANCE.md`), run through this
 * package's own pre-processing on the authority paths: the strict-envelope
 * refusal and `decode_receipt`, and the COSE-versus-raw grant dispatch. The
 * hand-built receipts in `receipt-01.ts` do not reach these cases.
 *
 * The verdict for a row is the vector's `expect`, read from the file. The only
 * thing mapped here is where this package reports it: an envelope refusal is
 * the binding stage's reason, and a grant refusal is the same.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  readStatementEnvelope,
  statementEntryDigest,
  readUnprotectedHeader,
} from "@forestrie/receipt-verify";
import {
  decodeReceipt,
  verifyGrantReceipt,
  verifyReceipt,
} from "../../src/core/index.js";

type Expect = {
  result: "accept" | "reject";
  reason?: string;
  entry_digest_hex?: string;
};
type Vectors = {
  keys: { sealer: { public_x_hex: string; public_y_hex: string } };
  statements: { name: string; statement_hex: string; expect: Expect }[];
  inclusion_receipts: {
    name: string;
    entry: { kind: string; statement_hex?: string };
    receipt_hex: string;
  }[];
  transparent_statements: {
    name: string;
    kind: "statement" | "grant";
    transparent_statement_hex: string;
    expect: Expect & { receipt_index?: number };
  }[];
};

const VECTORS = JSON.parse(
  readFileSync(
    new URL("../vectors/mmr-profile-01.json", import.meta.url),
    "utf8",
  ),
) as Vectors;

const hex = (s: string) =>
  new Uint8Array(s.match(/../g)?.map((b) => parseInt(b, 16)) ?? []);

const SEALER_XY = hex(
  VECTORS.keys.sealer.public_x_hex + VECTORS.keys.sealer.public_y_hex,
);
const TRUST = { root: "known-log-key" as const, keyXy: SEALER_XY };

/** The -01 receipt of the statement at node 3, and that statement. */
const AT_3 = (() => {
  const row = VECTORS.inclusion_receipts.find(
    (r) => r.name === "accept/statement-at-3",
  )!;
  return {
    receipt: hex(row.receipt_hex),
    statement: hex(row.entry.statement_hex!),
  };
})();

const AT_3_DIGEST = Array.from(
  await statementEntryDigest(AT_3.statement),
  (b) => b.toString(16).padStart(2, "0"),
).join("");

describe("the statement vectors, through verify_receipt", () => {
  it.each(VECTORS.statements.map((s) => [s.name, s] as const))(
    "%s",
    async (_name, row) => {
      const r = await verifyReceipt({
        receipt: AT_3.receipt,
        statement: hex(row.statement_hex),
        trust: TRUST,
      });
      if (row.expect.result === "reject") {
        expect(r.ok).toBe(false);
        expect(r.stage).toBe("binding");
        expect(r.reason).toBe(row.expect.reason);
        // Refused before the receipt was read: nothing ran, nothing is ok.
        expect(r.stages.map((s) => s.status)).toEqual([
          "skipped",
          "skipped",
          "skipped",
          "failed",
        ]);
        expect(r.questions.sealing.status).toBe("not_answered_by_this_root");
      } else {
        // Admitted by the envelope. The statement at node 3 commits one
        // digest; a row with that digest verifies, any other is refused by
        // the leaf, never by the envelope.
        if (row.expect.entry_digest_hex === AT_3_DIGEST) {
          expect(r.reason).toBeUndefined();
          expect(r.ok).toBe(true);
        }
        expect(r.reason ?? "").not.toMatch(
          /^envelope_|^protected_header_|^webauthn_entry_|^endorsement_/,
        );
      }
    },
  );
});

describe("the transparent grant vectors, through verify_grant_receipt", () => {
  const rows = VECTORS.transparent_statements.filter(
    (t) =>
      t.kind === "grant" &&
      // The owner's signature over the payload is the grant chain's check,
      // which this tool does not walk (the append-authority question reports
      // what the leaf commits, not who signed it).
      t.name !== "reject/grant-owner-signature",
  );
  it.each(rows.map((t) => [t.name, t] as const))("%s", async (_name, row) => {
    const committedGrant = hex(row.transparent_statement_hex);
    const receipts = readUnprotectedHeader(
      readStatementEnvelope(committedGrant),
    ).get(394) as Uint8Array[];
    const result = await verifyGrantReceipt({
      receipt: receipts[row.expect.receipt_index ?? 0]!,
      committedGrant,
      trust: TRUST,
    });
    if (row.expect.result === "accept") {
      expect(result.reason).toBeUndefined();
      expect(result.ok).toBe(true);
    } else {
      expect(result.ok).toBe(false);
      expect(result.reason).toContain(row.expect.reason);
      // The explanation follows the reason: a field-rule refusal is not an
      // envelope refusal, and a receipt-count refusal is neither.
      const cause: Record<string, string> = {
        grant_payload_mismatch: "field rules",
        receipt_count: "receipt count",
      };
      const want = cause[row.expect.reason ?? ""];
      if (want !== undefined) {
        for (const q of [
          "append-authority",
          "attribution",
          "sealing",
        ] as const) {
          expect(result.questions[q].note, q).toContain(want);
          expect(result.questions[q].note, q).not.toContain("envelope");
          // The receipt commits the grant's fields, and was never read, so
          // no refusal here says the log did not admit the grant.
          expect(result.questions[q].note, q).not.toContain("not admitted");
          expect(result.questions[q].note, q).not.toContain(
            "cannot be the leaf",
          );
        }
      }
    }
  });
});

describe("the accepted inclusion receipts, through decode_receipt", () => {
  // A receipt a verifier accepts is one the decoder renders (ADR-0075).
  it.each(
    VECTORS.inclusion_receipts
      .filter((r) => r.name.startsWith("accept/"))
      .map((r) => [r.name, r] as const),
  )("%s", (_name, row) => {
    expect(() => decodeReceipt(hex(row.receipt_hex))).not.toThrow();
  });
});
