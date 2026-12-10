// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** The AWS service a failure came from. A later release may add services. */
public enum Service {
  KMS,
  DYNAMODB,
}
