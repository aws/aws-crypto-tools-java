# O-020: No StructuredEncryption or MPL class escapes a DB-ESDK operation (builds O-018)
- Status: approved
- Proposed: by the operator, after run 2026-11-30-3 started
- Decided: 2026-11-30, by the operator, in the resumed assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "O-020, no StructuredEncryption or MPL class escapes a DB-ESDK operation. The
operator: "it doesn't seem right to have StructuredEncryption classes escape on the dbesdk", and the
operator's `errorhandling/FailureHandler.java:55-58` says a DB-ESDK operation never throws them. Add
the DB-ESDK classes the examples import (`dynamodb.exceptions`: `AccessDeniedException`,
`InternalException`, `InvalidMaterialsException`, `MalformedHeaderOrFooterException`,
`MissingEncryptionAttributesException`, `NoMatchingDataKeyException`, `NoResponseException`,
`ResourceNotFoundException`, `SecurityProviderException`, `ThrottlingException`, plus the ones already
built), with the hierarchy of O-001, O-006 builders, and the accessors the examples call (for example
`resource()`, `service()`, `awsErrorCode()`, `isRetryable()`, `encryptedDataKeys()`). Convert every
StructuredEncryption kind into its DB-ESDK kind at the DB-ESDK boundary, the StructuredEncryption
exception as the cause, details copied; MPL's `ConflictException` becomes `ServiceException` (O-002,
1H). `EncryptionContextMismatchException` has no DB-ESDK class in the examples: report it as
`VerificationFailedException` (D-004: verification failures) and list that choice for the operator.
Build decision 1 (O-018) here, because `NoMatchingDataKeyException` can't be converted without it:
the classification function next to `internal.mpl.MplFailures`, by the current native MPL types. Add
a test that fails if any non-DB-ESDK exception class leaves a public DB-ESDK operation for the
failures the examples show. Replace tests that pin a StructuredEncryption class escaping (for example
`DynamoDbEncryptionInterceptorTest.java` 119-122, 143-146) with checks that don't depend on the
escape. The error-handling examples still need not compile (D-011); list the ones that would now
compile."

- The `EncryptionContextMismatchException` -> DB-ESDK `VerificationFailedException` mapping is listed
  for the operator's confirmation in run 2026-11-30-3's decision list.
