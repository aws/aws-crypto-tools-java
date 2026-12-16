// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/**
 * The algorithm-suite facts the structured-encryption pipeline needs, resolved
 * from the MPL suite by the caller (Header.dfy {@code GetAlgorithmSuite}).
 * Keeping this a plain descriptor keeps the crypto pipeline free of any MPL
 * dependency: the seam that owns the CMM populates these from the real suite.
 *
 * @param flavor the header format flavor byte (0x00 no-ECDSA, 0x01 ECDSA P-384)
 * @param hasEcdsaSignature whether the footer carries an ECDSA signature
 * @param keyDerivationHmac JCA Mac name for the field-root-key HKDF
 * @param commitmentHmac JCA Mac name for the commit-key HKDF and the commitment
 * @param symmetricSignatureHmac JCA Mac name for recipient tags
 * @param encryptionKeyLength field-root-key length in bytes
 * @param commitmentKeyLength commit-key length in bytes
 */
public record AlgorithmSuite(
  byte flavor,
  boolean hasEcdsaSignature,
  String keyDerivationHmac,
  String commitmentHmac,
  String symmetricSignatureHmac,
  int encryptionKeyLength,
  int commitmentKeyLength
) {
  private static final byte DBE_ALGORITHM_FAMILY = 0x67;

  /**
   * The descriptor for the DBE suite with this two-byte algorithm suite ID (0x67 0x00 or 0x67 0x01),
   * or {@code null} when the ID is not a DBE suite's. Both DBE suites use HMAC-SHA-512 key
   * derivation and commitment, HMAC-SHA-384 recipient tags and 32-byte keys; only the flavor and
   * the ECDSA signature differ.
   */
  public static AlgorithmSuite forBinaryId(byte[] binaryId) {
    if (
      binaryId.length != 2 ||
      binaryId[0] != DBE_ALGORITHM_FAMILY ||
      (binaryId[1] != 0x00 && binaryId[1] != 0x01)
    ) {
      return null;
    }
    byte flavor = binaryId[1];
    return new AlgorithmSuite(
      flavor,
      flavor == 0x01,
      "HmacSHA512",
      "HmacSHA512",
      "HmacSHA384",
      32,
      32
    );
  }
}
