// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.Objects;

/**
 * The algorithm-suite facts the structured-encryption pipeline needs, resolved from the MPL suite
 * by the caller (Header.dfy {@code GetAlgorithmSuite}). Keeping this a plain descriptor keeps the
 * crypto pipeline free of any MPL dependency: the seam that owns the CMM populates these from the
 * real suite.
 */
public final class AlgorithmSuite {
  private final byte flavor;
  private final boolean hasEcdsaSignature;
  private final String keyDerivationHmac;
  private final String commitmentHmac;
  private final String symmetricSignatureHmac;
  private final int encryptionKeyLength;
  private final int commitmentKeyLength;

  /**
   * @param flavor the header format flavor byte (0x00 no-ECDSA, 0x01 ECDSA P-384)
   * @param hasEcdsaSignature whether the footer carries an ECDSA signature
   * @param keyDerivationHmac JCA Mac name for the field-root-key HKDF
   * @param commitmentHmac JCA Mac name for the commit-key HKDF and the commitment
   * @param symmetricSignatureHmac JCA Mac name for recipient tags
   * @param encryptionKeyLength field-root-key length in bytes
   * @param commitmentKeyLength commit-key length in bytes
   */
  public AlgorithmSuite(
      byte flavor,
      boolean hasEcdsaSignature,
      String keyDerivationHmac,
      String commitmentHmac,
      String symmetricSignatureHmac,
      int encryptionKeyLength,
      int commitmentKeyLength) {
    this.flavor = flavor;
    this.hasEcdsaSignature = hasEcdsaSignature;
    this.keyDerivationHmac = keyDerivationHmac;
    this.commitmentHmac = commitmentHmac;
    this.symmetricSignatureHmac = symmetricSignatureHmac;
    this.encryptionKeyLength = encryptionKeyLength;
    this.commitmentKeyLength = commitmentKeyLength;
  }

  public byte flavor() {
    return flavor;
  }

  public boolean hasEcdsaSignature() {
    return hasEcdsaSignature;
  }

  public String keyDerivationHmac() {
    return keyDerivationHmac;
  }

  public String commitmentHmac() {
    return commitmentHmac;
  }

  public String symmetricSignatureHmac() {
    return symmetricSignatureHmac;
  }

  public int encryptionKeyLength() {
    return encryptionKeyLength;
  }

  public int commitmentKeyLength() {
    return commitmentKeyLength;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof AlgorithmSuite)) {
      return false;
    }
    AlgorithmSuite that = (AlgorithmSuite) other;
    return flavor == that.flavor
        && hasEcdsaSignature == that.hasEcdsaSignature
        && Objects.equals(keyDerivationHmac, that.keyDerivationHmac)
        && Objects.equals(commitmentHmac, that.commitmentHmac)
        && Objects.equals(symmetricSignatureHmac, that.symmetricSignatureHmac)
        && encryptionKeyLength == that.encryptionKeyLength
        && commitmentKeyLength == that.commitmentKeyLength;
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        flavor,
        hasEcdsaSignature,
        keyDerivationHmac,
        commitmentHmac,
        symmetricSignatureHmac,
        encryptionKeyLength,
        commitmentKeyLength);
  }

  @Override
  public String toString() {
    return "AlgorithmSuite[flavor="
        + flavor
        + ", hasEcdsaSignature="
        + hasEcdsaSignature
        + ", keyDerivationHmac="
        + keyDerivationHmac
        + ", commitmentHmac="
        + commitmentHmac
        + ", symmetricSignatureHmac="
        + symmetricSignatureHmac
        + ", encryptionKeyLength="
        + encryptionKeyLength
        + ", commitmentKeyLength="
        + commitmentKeyLength
        + "]";
  }

  private static final byte DBE_ALGORITHM_FAMILY = 0x67;

  /**
   * The descriptor for the DBE suite with this two-byte algorithm suite ID (0x67 0x00 or 0x67
   * 0x01), or {@code null} when the ID is not a DBE suite's. Both DBE suites use HMAC-SHA-512 key
   * derivation and commitment, HMAC-SHA-384 recipient tags and 32-byte keys; only the flavor and
   * the ECDSA signature differ.
   */
  public static AlgorithmSuite forBinaryId(byte[] binaryId) {
    if (binaryId.length != 2
        || binaryId[0] != DBE_ALGORITHM_FAMILY
        || (binaryId[1] != 0x00 && binaryId[1] != 0x01)) {
      return null;
    }
    byte flavor = binaryId[1];
    return new AlgorithmSuite(
        flavor, flavor == 0x01, "HmacSHA512", "HmacSHA512", "HmacSHA384", 32, 32);
  }
}
