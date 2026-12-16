# Independent review: NoBeaconMessage
Base: 85ec250eda820740807ad7f52332069836729834  Head: c339708e9419ec42d420ec32a68d1c8a5ec148c7  Reviewer: dbesdk-native-java-reviewer
Blocking findings: 0
Non-blocking findings: 4

## Blocking
none

## Non-blocking
- dbesdk/src/main/java/software/amazon/cryptography/dbencryptionsdk/dynamodb/transforms/DynamoDbEncryptionTransforms.java:947 — The message text differs from Dafny on purpose. The operator approved this in D-146, and it matches the text already used at QueryBeaconizer.java:494 and :503. The error condition and kind did not change: the check is still the first encrypted `Attribute` token, after name resolution, and it still throws `UnsupportedRequestException`. Recorded here so the divergence is visible, not as a defect. Evidence: Dafny `DynamoDbEncryption/dafny/DynamoDbEncryption/src/FilterExpr.dfy:2020-2022` (origin/main b2ae6f06): `UsesEncryptedField` then `Fail(E("Query is using encrypted field : " + hasEncField.value + "."))`. Decision: `.agent-reports/dbesdk-native-java/decisions/D-146-no-beacon-message-clearer-text.md`.
- DynamoDbEncryptionTransforms.java:947 and QueryBeaconizer.java:494, :503 — The same message format is now written out in three places. If one copy changes, the other two drift. A shared private static formatter in the package would keep them in sync. Minor, unsure whether it is worth a helper (translation guidelines §3.4 "Helper discipline"). Evidence: `grep -rn "cannot be searched without a beacon" dbesdk/src` lists those three main-code sites.
- DynamoDbEncryptionTransforms.java:934-935 — The new comment sentence ("Dafny's message is ...; this one says what is missing, and reads right for a Scan too.") partly describes code that is not here, which is a writing-comments tell. It is defensible, because it records an intentional divergence from the source of truth that a parity reader would otherwise flag. A shorter form could cite D-146 instead of judging the wording. Unsure. Evidence: writing-comments skill ("absent code"/history tells).
- .agent-reports/dbesdk-native-java/dbesdk-behavior/NoBeaconMessage.md (spec, not code) — The spec cites "`DDBSupport.dfy` `TestBeaconize`" for the message. `DDBSupport.dfy` only calls `TestBeaconize` (lines 342 and 422). The message text is in `FilterExpr.dfy:2022` (`TestParsedExpr`, reached from `TestBeaconize` at `FilterExpr.dfy:2028`). The test comment at DynamoDbEncryptionTransformsTest.java:229 already cites FilterExpr.dfy correctly. Evidence: `git grep -n "TestBeaconize(" origin/main -- DynamoDbEncryption/dafny/DynamoDbEncryption/src` in the DB-ESDK repo.

Tests: the changed assertions at DynamoDbEncryptionTransformsTest.java:241-246 and :285 pin the exact kind through `refusal()`, which is `assertThrowsExactly(UnsupportedRequestException.class, ...)` at line 305-306. They also pin the full message, including the resolved name (`#s` resolves to `secret`) and first-occurrence order (`secretFirst`). They would fail against the old text, against the wrong attribute name, or against a different exception kind. The length-before-beacon order is still pinned at line 284. No falsifiability gap found.

Conventions: no public API, type, or exception change. The builder style matches the neighbouring `QueryBeaconizer` call, so no SDK v2 comparison was needed.

## Not checked
- I did not run the unit tests (`./gradlew test` in `dbesdk/`), because it writes build output outside the allowed write path. I verified the assertions by reading only.
- I could not grep `aws-crypto-tools-commons` for the old text: the command was rejected in this non-interactive session. The spec's claim that no commons test reads the message is unverified by me. In this worktree, `grep -rn "is using encrypted field" dbesdk test-server` finds the old text only in the new source comment and in stale `dbesdk/build/tmp` class stashes.
- I did not read `dbesdk/examples` for the message. The spec says no example reads it.
