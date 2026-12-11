// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** The type of a {@link Resource}. A later release may add types. */
public enum ResourceType {
  KMS_KEY,
  DYNAMODB_TABLE,
  BRANCH_KEY,
  CACHE,
  KEYRING,
  CRYPTOGRAPHIC_MATERIALS_MANAGER,
}
