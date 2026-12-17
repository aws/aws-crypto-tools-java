// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.security.PublicKey;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Resolved decryption materials — the output of a CMM's DecryptMaterials, passed to the pipeline as
 * plain data. The suite here governs all decryption crypto and may differ from the header's.
 *
 * @param plaintextDataKey the data key, or {@code null} when the CMM returned none
 * @param algorithmSuite the DBE suite, or {@code null} when the CMM returned another suite
 * @param symmetricSigningKey the signing key for the data key that decrypted
 * @param verificationKey supplies the ECDSA verification key when the signature is verified;
 *     present only for a signing suite. It throws there if the materials manager's key can't be
 *     used, which is where Dafny first uses the key.
 */
public final class DecryptionMaterials {
  private final byte[] plaintextDataKey;
  private final AlgorithmSuite algorithmSuite;
  private final Map<String, byte[]> encryptionContext;
  private final byte[] symmetricSigningKey;
  private final Supplier<PublicKey> verificationKey;

  public DecryptionMaterials(
      byte[] plaintextDataKey,
      AlgorithmSuite algorithmSuite,
      Map<String, byte[]> encryptionContext,
      byte[] symmetricSigningKey,
      Supplier<PublicKey> verificationKey) {
    this.plaintextDataKey = plaintextDataKey;
    this.algorithmSuite = algorithmSuite;
    this.encryptionContext = encryptionContext;
    this.symmetricSigningKey = symmetricSigningKey;
    this.verificationKey = verificationKey;
  }

  public byte[] plaintextDataKey() {
    return plaintextDataKey;
  }

  public AlgorithmSuite algorithmSuite() {
    return algorithmSuite;
  }

  public Map<String, byte[]> encryptionContext() {
    return encryptionContext;
  }

  public byte[] symmetricSigningKey() {
    return symmetricSigningKey;
  }

  public Supplier<PublicKey> verificationKey() {
    return verificationKey;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof DecryptionMaterials)) {
      return false;
    }
    DecryptionMaterials that = (DecryptionMaterials) other;
    return Objects.equals(plaintextDataKey, that.plaintextDataKey)
        && Objects.equals(algorithmSuite, that.algorithmSuite)
        && Objects.equals(encryptionContext, that.encryptionContext)
        && Objects.equals(symmetricSigningKey, that.symmetricSigningKey)
        && Objects.equals(verificationKey, that.verificationKey);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        plaintextDataKey, algorithmSuite, encryptionContext, symmetricSigningKey, verificationKey);
  }

  @Override
  public String toString() {
    return "DecryptionMaterials[plaintextDataKey="
        + plaintextDataKey
        + ", algorithmSuite="
        + algorithmSuite
        + ", encryptionContext="
        + encryptionContext
        + ", symmetricSigningKey="
        + symmetricSigningKey
        + ", verificationKey="
        + verificationKey
        + "]";
  }
}
