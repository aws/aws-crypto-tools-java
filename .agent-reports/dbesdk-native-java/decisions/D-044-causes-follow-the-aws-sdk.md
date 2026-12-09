# D-044: Causes follow the AWS SDK: each library sets the exception it caught as the cause, and the full chain is kept
- Status: approved
- Decided: by the operator in chat, 2026-12-08 ("check how AWS SDK rewraps exceptions? We should
  follow that except for adding kind object. Also, the full stack trace should be included instead of
  just the lowest layer of the exception"), with the Chorus doc `3vo1J94gFQEy` Q6 addition "The whole
  stack trace will be kept, all the way to the bottom"
- Recorded: 2026-12-09, after run 2026-12-08-1 ended
- Replaces: D-030 (flat causes: the original outside exception as the cause, library exceptions
  suppressed)

## How the AWS SDK rewraps (sdk-core 2.31.48 sources)
- One level per wrap, the caught exception as the cause: `ThrowableUtils.failure` and `asSdkException`
  (`SdkClientException.builder().cause(t)`), `AmazonSyncHttpClient.java:213-214`,
  `CombinedResponseHandler.java:109,132`. The cause keeps its own chain, so a printed stack trace goes
  all the way down.
- An exception already of its own type passes through unchanged (`asSdkException`; `failure` for any
  `RuntimeException`).
- With no message set, the message is the cause's (`SdkException.java:59-67`), which doc Q10 now also
  says.
- After its retries, the SDK throws the last attempt's exception and adds each earlier attempt as a
  suppressed `SdkClientException` holding only its message (`RetryableStageHelper.java:158-172`).

## Decision
A KMS failure during `decryptItem` arrives as
`DB-ESDK AccessDeniedException -> StructuredEncryption exception -> MPL exception -> KmsException`,
each the cause of the one before. A DB-ESDK exception reaching the DB-ESDK passes through unchanged.
The DB-ESDK still adds `kind()` and copies the details a caller acts on (`service()`, `resource()`,
`retryKind()`) to the exception thrown; `errorCode()` and `requestId()` still come from the AWS SDK
exception found in the cause chain (D-029); `findCause(Class)` walks the chain.

Doc Q3 is unchanged: no StructuredEncryption, MPL or JCE exception is ever thrown to the caller; they
appear only as causes.

## Follow-ups
- Library: run 2026-12-08-1's FlatCauses (5634617, 4aa8825, 6a403d4, 082cb88) built D-030; undo the
  `addSuppressed` placement in the MPL's `MaterialProvidersException` constructor,
  `CmmMaterialResolver.withMplBelow` and the `DynamoDbEncryptionException` constructor, and
  `FlatCausesTest`'s "no Caused by naming a library class" check.
- Doc: Q6's text ("always the original outside exception", "stack traces stay short") needs
  rewording in the Chorus doc (sidekirb).
