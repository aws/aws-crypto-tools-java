// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

/**
 * The AWS service that failed or answered with the failure; see {@link
 * DynamoDbEncryptionException#service()}. More services may be added, so a {@code switch} over it
 * needs a {@code default} branch.
 */
public enum Service {
  /** AWS Key Management Service, called by the AWS KMS keyrings and the key store. */
  KMS,
  /** Amazon DynamoDB, called by the key store. */
  DYNAMODB,
}
