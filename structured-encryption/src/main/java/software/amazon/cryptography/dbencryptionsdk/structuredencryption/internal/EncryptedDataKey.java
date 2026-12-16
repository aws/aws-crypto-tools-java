// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/**
 * One encrypted data key as it appears in the header (Header.dfy
 * {@code SerializeOneDataKey}, {@code GetOneDataKey}). All three fields are length-prefixed byte strings on the
 * wire; they are opaque to this module, which only serializes and parses them.
 */
public record EncryptedDataKey(
  byte[] keyProviderId,
  byte[] keyProviderInfo,
  byte[] ciphertext
) {}
