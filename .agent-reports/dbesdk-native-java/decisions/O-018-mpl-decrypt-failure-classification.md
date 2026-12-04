# O-018: How a native MPL decrypt failure surfaces: one DB-ESDK kind per case (built with O-020)
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 1)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "Decision 1 (record now; build in a later error-handling run, not this one): when
native MPL's decrypt fails, the DB-ESDK keeps reporting a different DB-ESDK kind per case, not one
class:
- every failure, nested ones included, is "this data key is for another key": the DB-ESDK
  `NoMatchingDataKeyException`, with `encryptedDataKeys()` from the item's header;
- a decryption failed (wrong key bytes, changed key attributes; AES-GCM rejected the data key):
  `VerificationFailedException`;
- only AWS errors (for example AWS KMS `InvalidCiphertextException`, throttling): the DB-ESDK
  `ServiceException` with the AWS details;
- a mix of a decryption failure and an AWS error (for example a multi keyring): the decryption
  failure wins, `VerificationFailedException` (operator: "output a decryption exception makes more
  sense than an AWS failure");
- retryable if any failure is.
The MPL's error handling is not decided, but it will not be one class for every case. So the
classification lives in one internal function next to `internal.mpl.MplFailures`, the only code that
knows how native MPL reports each case; until the MPL distinguishes them, it classifies by the
current native MPL types. Record this for the operator's MPL proposal too."

- Amended 2026-11-30 (resumed run 2026-11-30-3): the operator's O-020 moves the build into this run:
  "Decision 1 (recorded as O-018; built in this run as part of O-020)".
- For the operator's MPL error-handling proposal: the DB-ESDK needs the MPL to let it tell apart
  "no key matched", "a decryption failed" and "an AWS call failed", per nested failure, plus a
  retryable signal.
