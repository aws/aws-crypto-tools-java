# D-001: StructuredEncryption is a separate, database-agnostic library that calls the CMM
- Status: approved
- Decided: 2026-11-25, by the operator (Huaye), in a conversation with sidekirb
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
StructuredEncryption stays a separate library that knows nothing about DynamoDB. As in Dafny, it
calls the CMM itself (`GetEncryptionMaterials` on write step W8, `DecryptMaterials` on read step
R9 of the failure flow map).

## Sources
- `~/workplace/HuayePersonalNotes/src/HuayePersonalNotes/2 - Literature/DB-ESDK Failure Flow Map.md`, section 1 Key Points:
  "**StructuredEncryption keeps calling the CMM, and wraps what fails.** As in Dafny, StructuredEncryption calls the CMM in W8 and R9. It is a separate, database-agnostic library, and like MPL and the DB-ESDK it rethrows a dependency's failure as its own exception of the same kind."
- Same file, References: "StructuredEncryption boundary and error handling: conversation with Huaye on 2026-11-25 (StructuredEncryption is a separate, database-agnostic library; it calls the CMM; it wraps dependency failures in its own exceptions of the same kind; the table name input becomes `namespace`), and on the exception names and `ValidationException` subclasses."
- `~/workplace/HuayePersonalNotes/src/HuayePersonalNotes/0 - Journal/Agent Activity/sidekirb-log.md`, entry "edit | 2026-11-25 | Failure flow map: StructuredEncryption keeps the CMM call":
  "Updated [[DB-ESDK Failure Flow Map]] and Chorus uerWziaVzgYL for Huaye's 2026-11-25 decisions: StructuredEncryption is a separate, database-agnostic library that calls the CMM and wraps dependency failures in its own exceptions; the table name input becomes `namespace`."

## Native status
Matches the code: `StructuredEncryptionClient` calls the CMM through
`dynamodb.internal.mpl.CmmMaterialResolver`.
