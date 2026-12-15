// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** The AWS service a failure came from. A later release may add services. */
public enum Service {
  KMS("AWS KMS"),
  DYNAMODB("Amazon DynamoDB");

  private final String displayName;

  Service(String displayName) {
    this.displayName = displayName;
  }

  /**
   * The service's name as AWS writes it, such as {@code Amazon DynamoDB}, for messages and logs.
   */
  @Override
  public String toString() {
    return displayName;
  }
}
