// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption;

/**
 * What encryption does to one field of a structure; for the DynamoDB Encryption Client, one
 * attribute of an item.
 *
 * <p>Every action except {@link #DO_NOTHING} signs the field: the footer authenticates its value,
 * type and position, so decryption fails if the field is changed, removed or moved. Only {@link
 * #ENCRYPT_AND_SIGN} also encrypts it.
 */
public enum CryptoAction {
  /** Encrypt the value and sign it. */
  ENCRYPT_AND_SIGN,

  /**
   * Sign the value, leave it in plaintext, and add it to the encryption context the keyring or
   * CMM receives. Using it on any field makes the header version 2.
   */
  SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,

  /** Sign the value and leave it in plaintext. */
  SIGN_ONLY,

  /** Leave the value in plaintext and unsigned. */
  DO_NOTHING,
}
