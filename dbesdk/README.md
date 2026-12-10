## AWS Database Encryption SDK for DynamoDB, native Java

### AWS SDK for Java v2 version

This library is built and tested with the AWS SDK for Java v2 version 2.31.48. It imports the
SDK's BOM as a platform and doesn't force that version on your build, so your build can resolve a
newer one. The exceptions classify AWS failures by `SdkException`, `AwsServiceException` and the
AWS error code, which don't change across SDK minor versions.
