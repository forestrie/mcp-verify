# Fixture provenance

Everything under `fixtures/golden/` is **frozen bytes**, copied byte-for-byte
from the `@forestrie/receipt-verify` golden vectors. Regeneration is a
deliberate act, never a casual fix for a red test.

## Source

| | |
|---|---|
| Repo | `forestrie/canopy` (public, MIT) |
| Commit | `314d13df4a686ecc0f6463844ccd74f06aacb546` |
| Path | `packages/libs/receipt-verify/test/fixtures/golden/` |
| Copied on | 2026-09-05 |
| Licence | MIT (the `@forestrie/receipt-verify` package declares MIT) |

The bytes are also identical to those at canopy
`1f199e8c9156200c06f8f455e277e4b032663c52`, an earlier commit —
the fixtures have not moved between those two commits, which is the whole
point of calling them frozen.

## Regenerated 2026-09-20 for the signed checkpoint tree size (ADR-0066)

Every file under `golden/` was replaced on 2026-09-20 with canopy's regenerated
set (canopy main at `d7e7a61`, landed by canopy #255, devdocs plan-2609-10
slice 04). A checkpoint now carries its sealed tree size under protected
label `-65933`, the consistency proof must have exactly the shape the two
sizes imply, and the protected header must be deterministic CBOR;
`@forestrie/receipt-verify` 2.0.0 rejects a checkpoint without the label.
The old bytes cannot be re-verified by the new library, so canopy
regenerated the grant goldens with a fresh signing key (the manifest's
`grantDataHex` changed with it) and the burial bundle with a new chain key
and low-s signatures. The manifests' comments record the same. This
package copied them byte-for-byte, as the rule below says, and nothing in
`src/` reads any value that moved except through the manifests.

## What is here

| File | What it is |
|---|---|
| `golden/manifest.json` | Golden conformance manifest. `genesisSha256` / `receiptSha256` are the pin; `logId` + `grantDataHex` + `idtimestampBe8Hex` are what the committed grant is reconstructed from. Copied **verbatim** — do not reformat. |
| `golden/grant-genesis.cbor` | 160 B forest-genesis document (schema v2, ES256 bootstrap key). The `genesis` root. |
| `golden/grant-receipt.cbor` | 118 B COSE receipt over a grant leaf. **Detached payload** — the signature covers the MMR peak, which is why the stage collapse in `docs/trust-roots.md` happens at all. |
| `golden/burial/manifest.json` | Burial-bundle manifest: public key, leaf, buried peak, final accumulator, per-checkpoint digests. |
| `golden/burial/burial-receipt.cbor` | A receipt whose peak the log has since buried. |
| `golden/burial/sth-000{0..3}.cbor` | The retained `.sth` checkpoint chain that re-anchors it. |

## Why they are at the repo root and not under `test/`

Upstream keeps them in `test/fixtures/golden/` and excludes `test/` from the
published tarball. Here they must **ship**: `npx @forestrie/mcp-verify demo`
and the `forestrie://fixtures/golden/…` MCP resources have to work from a
fresh install with no repo checkout. Root placement plus `fixtures` in
`package.json#files` is the smallest way to say that.

`.prettierignore` excludes `fixtures/` and `*.cbor`. Prettier rewriting
`manifest.json` would not break the `.cbor` digests, but it would create a
diff that looks like tampering — and the pin test would then be asserting
against a file someone's editor had touched.

## Regenerated 2026-12-05 for the draft -01 receipt (protocol ADR-0072)

Every file under `golden/` was replaced with canopy's set regenerated on
2026-12-04 for the draft -01 receipt: tag 18, protected `{1: -7, 395: 3}`,
one array-form proof at 396 with its ts-leaf-data, and a grant's
entry-digest the inner hash of its packed fields. Copied byte-for-byte from
canopy `main` at `6e124ff6ed21909dd508f1d64ae33dd04e3f089e` (FOR-749,
canopy#304), where the files last changed. The manifests moved with them:
`golden/manifest.json` carries `idtimestamp` where it carried
`idtimestampBe8Hex`, and the burial manifest carries `entryDigestHex`. The
earlier bytes are -00 and cannot verify under `@forestrie/receipt-verify`
4.1.0.

## Regeneration

Upstream, not here:

```
# in a canopy checkout
pnpm --filter @forestrie/receipt-verify exec tsx scripts/export-golden-vectors.ts
pnpm --filter @forestrie/receipt-verify exec tsx scripts/export-burial-bundle.ts
```

Then copy the whole directory across again and update the commit hash above in
the same PR. `test/core/golden-pin.test.ts` fails until the digests and the
manifests agree, which is the point.

## The lane-A bundle and the self-registration bundle are gone

`fixtures/lane-a/` (a real receipt from a public lane and the accumulator
the chain published for its log) and the frozen `test/fixtures/self-bundle/`
were real draft -00 captures. A -00 receipt does not verify under -01, and a
-01 capture needs a lane that runs -01, so both were removed rather than
regenerated synthetically and passed off as captures. When a lane runs -01,
capture them again. Until then the tests build equivalent -01 bundles at
run time (`test/core/receipt-01.ts`, `test/core/self-bundle.ts`), and say so.

`fixtures/self/` (this package's own release-time self-registration bundle)
is **generated and gitignored**, never committed.

## What is NOT a fixture

The **committed grant** for the golden receipt is not a file. It is
reconstructed at runtime from `manifest.json` by `src/node/fixtures.ts`
(`goldenCommittedGrant()`), using the same field layout as canopy's
`test/helpers/grant-receipt-fixture.ts` `grantWithData()`. Reconstructing it
rather than freezing a ninth file keeps the manifest the single source of
truth, and `test/core/verify-grant-receipt.test.ts` proves the reconstruction
is right by verifying the frozen receipt against the frozen genesis with it.

## The protocol -01 vectors

`test/vectors/mmr-profile-01.json` is copied byte-for-byte from
`forestrie/protocol` `vectors/fixtures/mmr-profile-01.json` at
`f1293feb19de45ee8f331efdec73ec98fd37ff2f` (SHA-256
`6c384f5efbbd7b79c50afbb9b62a45afcf22d48581d4c56a531a6ffcdfae82ec`, the
value in that repo's `vectors/SHA256SUMS`). `test/core/protocol-vectors.test.ts`
runs its `statements` and grant `transparent_statements` rows. It is under
`test/` and not shipped. Re-copy it, and update this hash, when protocol
changes the file.
