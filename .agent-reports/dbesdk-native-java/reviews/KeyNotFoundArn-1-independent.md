# Independent review: KeyNotFoundArn
Base: 37fac6f183a0c98f9692f1df40f7182b297d95fc  Head: 22dc89d22fba616e0313eecd691007ee43dce54d  Reviewer: dbesdk-native-java-reviewer
Blocking findings: 0
Non-blocking findings: 1

## Blocking
none

## Non-blocking
- .agent-reports/dbesdk-native-java/dbesdk-behavior/KeyNotFoundArn.md:6 (outside the reviewed code diff) — the spec says the example "now differs from main only by the key store names (D-051)", but D-051 is `D-051-failure-handler-looks-in-failures.md`. The key store rename comes from D-082 (`D-082-pr16-native-key-store-names.md`), and commit 36726043's message cites D-082 for the same change. The claim itself holds: `git -P diff f99a3f9f HEAD -- .../KeyNotFoundExample.java` shows only the `BranchKeyStore` to `DynamoDbKeyStore` rename and the moved `KmsConfiguration` import. Only the decision ID is wrong. Evidence: `ls .agent-reports/dbesdk-native-java/decisions/ | grep -E "D-051|D-082"`.

## Not checked
- I did not compile the examples source set (`./gradlew -p dbesdk build`, which runs `compileExamplesJava` and `checkAwsSdkVersion`). That build writes outputs outside the reviews folder, and this review may write only to the reviews folder. Instead I checked the call chain by reading the SDK source. In `Arn` at tag 2.31.48 (https://raw.githubusercontent.com/aws/aws-sdk-java-v2/2.31.48/core/arns/src/main/java/software/amazon/awssdk/arns/Arn.java), `fromString`, `toBuilder()`, `Builder.resource(String)`, `build()` and `toString()` all exist with these signatures. I also confirmed that the cached `arns-2.31.48.jar` contains `software/amazon/awssdk/arns/Arn.class`. Whether `checkAwsSdkVersion` passes with the new dependency I inferred from the BOM import at dbesdk/build.gradle.kts:73 and did not run.
- Behavior against Dafny does not apply. The change touches one example and one examples-only dependency, with no library code (D-167). For a KMS key ARN (`arn:<partition>:kms:<region>:<account>:key/<id>`), `Arn.fromString(...).toBuilder().resource(...)` and the removed `lastIndexOf(':')` slice produce the same string. The two differ only for input that is not an ARN: `Arn.fromString` now throws `IllegalArgumentException`, where the old slice built a malformed identifier. I checked this by reading `Arn.fromString`, not by running it.
- The diff adds or changes no tests, so there was nothing to check for falsifiability.
- I did not run the example, because it needs AWS resources.
