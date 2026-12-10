# AWS Database Encryption SDK for DynamoDB, native Java

## AWS SDK for Java v2 version

This library is built and tested with the AWS SDK for Java v2 version 2.31.48. It imports the
SDK's BOM as a platform without a strict version, so in a Gradle build the SDK resolves to 2.31.48
or to the newer version your build asks for. How the exceptions classify an AWS failure (its
`SdkException` or `AwsServiceException` class, the AWS error code, and the SDK's throttling and
retry rules) was tested with 2.31.48.
