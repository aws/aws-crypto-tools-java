# O-015: ItemEncryptorConfig is internal; the test server builds item encryptors through the public builders
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 6)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "make `ItemEncryptorConfig` non-public: move it under `internal`. Change the test
server (`ItemEncryptorFactory`, `NativeItemEncryptorClient`, their tests) to build item encryptors
through the public `ItemEncryptionSchema` and `DynamoDbItemEncryptor` builders, so the conformance
tests exercise the public API. If a Dafny configuration the test vectors send can't be expressed
through the public builders, list each one with the vector that needs it; don't keep the shortcut
silently."
