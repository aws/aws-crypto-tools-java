# Blocked components

## MergeMain: the MPL kind CUSTOM_COMPONENT has no StructuredEncryption counterpart (review blocked 3 times)
- Date / run: 2026-12-11, runs/2026-12-11-3.md
- Failing command: `independent-review.sh /tmp/mm-review-wt <review base> MergeMain .agent-reports/dbesdk-native-java/dbesdk-behavior/MergeMain.md 4` (exit 1)
- Failure output (reviews/MergeMain-4-independent.md): "StructuredEncryption still sends the MPL kind `CUSTOM_COMPONENT` to `default -> InternalException` ... This contradicts approved O-019 ... There are two ways out, and both are the operator's call: add a StructuredEncryption `CustomComponentException`, or have the operator record an exception to O-019 for this kind."
- Attempts (signature "CUSTOM_COMPONENT maps to InternalException", D-034 / O-019):
  1. Review 1 blocked on main's `ErrorKind` promising a class for `CUSTOM_COMPONENT`; I added the MPL `CustomComponentException` (bbd25ef). Review 2 then blocked because the DB-ESDK mapped that kind to `InternalException` (D-034).
  2. Mapped `CUSTOM_COMPONENT` to the DB-ESDK `CustomComponentException` in `MplFailures.sameKind` (ce0ed5d). Review 3 blocked: the StructuredEncryption path (a caller's keyring under an MPL multi keyring or default materials manager) still gave `InternalException`.
  3. The DB-ESDK reads the MPL kind under StructuredEncryption's exception (6ff2f2d, test `anMplCustomComponentExceptionUnderAnMplKeyringKeepsItsKind`, probe C4). Review 4 blocked: StructuredEncryption itself, a separate library, still reports `InternalException`, against O-019.
- What I think is wrong (unverified): the fix is a new public StructuredEncryption type, `structuredencryption.exceptions.CustomComponentException`, mapped from the MPL kind in `CmmMaterialResolver.sameKind` and to the DB-ESDK `CustomComponentException` in `MplFailures.fromStructuredEncryption`. O-019's words ("a counterpart for every MPL kind that can reach it") may already authorize it, but a new public exception class is a rule-14 decision, and the retry limit forbids a fourth try.
- What would unblock it: the operator chooses (a) add StructuredEncryption `CustomComponentException` (recommended; O-019's rule), or (b) record an O-019 exception for `CUSTOM_COMPONENT` (StructuredEncryption keeps `InternalException`, the DB-ESDK reads past it as built), or (c) drop the MPL `CustomComponentException` again and leave main's kind without a class until the MPL owners add one; then remove or close this entry.
- Status: open
