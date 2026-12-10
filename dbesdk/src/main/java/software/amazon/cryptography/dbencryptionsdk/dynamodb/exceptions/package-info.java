// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/**
 * The exceptions the DB-ESDK throws, all subclasses of {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException}.
 *
 * <p>A failure that AWS answered, or a call that got no answer, is classified from the AWS SDK for
 * Java v2 exception behind it: its class, {@code SdkException} or {@code AwsServiceException}, and
 * the AWS error code. This library is built and tested with SDK version 2.31.48; a newer SDK on
 * your classpath keeps those the same.
 */
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;
