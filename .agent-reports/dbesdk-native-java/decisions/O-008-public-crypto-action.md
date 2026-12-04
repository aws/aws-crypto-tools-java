# O-008: StructuredEncryption's CryptoAction becomes public API and is the one enum everywhere
- Status: approved (revised by the operator 2026-11-30; replaces the earlier wording that added a
  DB-ESDK `dynamodb.CryptoAction`)
- Proposed: runs 2026-11-28-1 and 2026-11-28-2 ("Decisions waiting on the operator")
- Decided: 2026-11-30, by the operator; revised the same day in the assignment for run 2026-11-30-2
- Recorded: 2026-11-30, run 2026-11-30-2 (the earlier wording, recorded in run 2026-11-30-1, is
  replaced)

## Decision
Operator's words: "reuse StructuredEncryption's enum; don't add a DB-ESDK `CryptoAction`. Make it
public API: move `structuredencryption.internal.CryptoAction` to
`software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction` (out of
`internal`), with Javadoc, and use that one enum everywhere."

- One enum: `software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction`
  (ENCRYPT_AND_SIGN, SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT, SIGN_ONLY, DO_NOTHING), used by
  StructuredEncryption, the DB-ESDK, and the test server. No DB-ESDK copy and no mapping layer.
- The uncommitted `dynamodb.CryptoAction` work from run 2026-11-30-1 was dropped.
