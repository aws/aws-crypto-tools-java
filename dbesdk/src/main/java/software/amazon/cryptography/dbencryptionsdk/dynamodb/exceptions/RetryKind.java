// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

/**
 * Why a retryable failure might succeed later; see {@link DynamoDbEncryptionException#retryKind()}.
 * More kinds may be added, so a {@code switch} over it needs a {@code default} branch.
 */
public enum RetryKind {
  /**
   * A service, or a component such as a keyring, asked the caller to slow down. Retry with
   * backoff.
   */
  THROTTLING,
  /**
   * A call got no answer: the request could not be sent, or the connection or a timeout failed
   * before a response arrived.
   */
  TRANSIENT,
  /**
   * AWS answered with an error that is not throttling and that the AWS SDK marks retryable, such as
   * a server-side error.
   */
  SERVER,
}
