# D-028: Every DB-ESDK exception has `kind()` returning an `ErrorKind`, one kind per class
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`, read 2026-12-08, updated 2026-12-08 19:17 UTC), Q2 and Q16
- Recorded: 2026-12-08, in the PR #16 update assignment
- Replaces: error-handling design proposal 1C's "one subclass per kind, with no kind enum and no
  `kind()` accessor" (`error-handling/dbesdk-error-handling-design-proposal.md:116`), as adopted
  through O-002

## Decision
Doc Q2: "by class, or by `kind()` (both will be available), which returns an `ErrorKind`. Each kind
has exactly one class." Why: "one `catch` or one `switch` then handles every failure, whichever style
the caller prefers."

The kinds and their classes are Q16's table:

| Class | Kind |
|---|---|
| `ValidationException` | `VALIDATION` |
| `InvalidConfigurationException` | `INVALID_CONFIGURATION` |
| `UnsupportedRequestException` | `UNSUPPORTED_REQUEST` |
| `InvalidItemException` | `INVALID_ITEM` |
| `MissingEncryptionAttributesException` | `MISSING_ENCRYPTION_ATTRIBUTES` |
| `MalformedHeaderOrFooterException` | `MALFORMED_HEADER_OR_FOOTER` |
| `VerificationFailedException` | `VERIFICATION_FAILED` |
| `NoMatchingDataKeyException` | `NO_MATCHING_DATA_KEY` |
| `InvalidMaterialsException` | `INVALID_MATERIALS` |
| `AccessDeniedException` | `ACCESS_DENIED` |
| `ResourceNotFoundException` | `RESOURCE_NOT_FOUND` |
| `ThrottlingException` | `THROTTLING` |
| `ServiceException` | `SERVICE` |
| `NoResponseException` | `NO_RESPONSE` |
| `CustomComponentException` | `CUSTOM_COMPONENT` |
| `SecurityProviderException` | `SECURITY_PROVIDER` |
| `InternalException` | `INTERNAL` |

Q16 is under the doc's "Out of Scope Items: these should be finalized during code review", so the
kind names may still change in code review. Doc Q15: every `switch` over `kind()` needs a `default`
branch, because a minor release may add a kind.

## Examples
PR #16 `errorhandling/FailureHandler.java` shows the `switch` over `kind()` beside the catch-by-class
style.
