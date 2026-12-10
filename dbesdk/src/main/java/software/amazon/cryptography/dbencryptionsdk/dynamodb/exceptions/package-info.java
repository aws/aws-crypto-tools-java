// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/**
 * The exceptions the DB-ESDK throws, all subclasses of {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException}.
 *
 * <p>A failure that AWS answered, or a call that got no answer, is classified from the AWS SDK for
 * Java v2 exception behind it: its class, {@code SdkException} or {@code AwsServiceException}, the
 * AWS error code, and the SDK's throttling and retry rules. This classification was tested with SDK
 * version 2.31.48.
 */
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;
