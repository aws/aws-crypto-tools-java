// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/**
 * The AWS service that a failed call went to; see {@link MaterialProvidersException#service()}.
 * More services may be added; a {@code switch} needs a {@code default} branch.
 */
public enum Service {
  /** AWS Key Management Service, called by the AWS KMS keyrings and the key store. */
  KMS,
  /** Amazon DynamoDB, called by the key store. */
  DYNAMODB,
}
