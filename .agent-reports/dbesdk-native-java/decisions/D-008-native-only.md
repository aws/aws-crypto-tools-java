# D-008: No Dafny-compiled code in the native APIs or the test-runner setup
- Status: approved
- Decided: 2026-11-27, by the operator, in the assignment for run 2026-11-27-6
- Recorded: 2026-11-27, run 2026-11-27-6

## Decision
Operator's words: "No Dafny-compiled code in the native APIs (library, StructuredEncryption) or
the test-runner setup (the native test server and its CI). Tests may still use Dafny-compiled code
as an oracle: keep CrossDecryptParityTest and its test-only Dafny DB-ESDK dependency."

## Consequence
- `dbesdk/` and `structured-encryption/` main classpaths: native MPL only (D-009), no Dafny DB-ESDK.
- `test-server/dbesdk/`: no Dafny-compiled DB-ESDK or MPL at all; a handler the native code can't
  serve fails as not implemented and its feature is in `unsupportedFeatures`.
- Test classpaths may carry Dafny-compiled artifacts as oracles (CrossDecryptParityTest).
