# D-046: A converted exception copies the dependency's message, one layer; a DB-ESDK exception has its own message
- Status: approved
- Decided: by the operator, 2026-12-09, in the assignment for run 2026-12-09-1: "Copy the
  dependency's message. No need to go deeper layers. And as an exception, dbesdk errors should have
  their own error message, which should be a no brainer."
- Recorded: 2026-12-09, at the start of run 2026-12-09-1
- Amends: D-045 (Q10), D-037

## Decision
- When the DB-ESDK converts a StructuredEncryption, MPL or JCE exception, its message is the message
  of the exception it converts: the dependency's exception, one layer. It does not dig down the cause
  chain for a deeper message. The AWS SDK's rule is the same (`SdkException.java:59-67`, sdk-core
  2.31.48: with no message set, the message is the cause's).
- An exception the DB-ESDK itself creates (a failed check of its own, an unsupported request, an
  invalid configuration or item, a missing encryption attribute and the like) has its own message,
  written for the caller, never copied from anywhere.
- A DB-ESDK exception reaching the DB-ESDK keeps its own message (it passes through unchanged, D-044).

## Unchanged
D-037: no caller relies on message text. D-036 (doc Q9) applies to copied messages too: nothing that
holds key material, plaintext, ciphertext, encryption-context values or item key values may reach a
message, accessor, cause, suppressed exception or `toString`.
