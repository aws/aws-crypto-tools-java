# KeyNotFoundArn (D-167)

No library change. `KeyNotFoundExample` builds the missing KMS key's ARN with the SDK's ARN parser again, as on
origin/main f99a3f9f (`Arn.fromString(kmsKeyArn).toBuilder().resource("key/" + MISSING_KMS_KEY_ID).build().toString()`),
instead of slicing the string at the last `:`. `dbesdk/build.gradle.kts` adds `software.amazon.awssdk:arns` to the
examples source set only (from the SDK BOM, so `checkAwsSdkVersion` still pins 2.31.48). The example now differs from
main only by the key store names (D-082).
