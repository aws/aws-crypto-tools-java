// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

/**
 * Whether items may be written/read in plaintext (DynamoDbEncryption.smithy {@code
 * PlaintextOverride}). The default when unspecified is {@code
 * FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ}.
 */
public enum PlaintextOverride {
  FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
  FORBID_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ,
  FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ,
}
