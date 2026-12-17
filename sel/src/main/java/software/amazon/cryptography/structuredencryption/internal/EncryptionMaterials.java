// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.security.PrivateKey;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Resolved encryption materials — the output of a CMM's GetEncryptionMaterials, passed to the
 * pipeline as plain data so the pipeline needs no MPL dependency
 * (AwsCryptographyDbEncryptionSdkStructuredEncryptionOperations.dfy {@code
 * GetStructuredEncryptionMaterials}). The full {@code encryptionContext} is the footer AAD; the
 * header stores it minus {@code requiredEncryptionContextKeys}.
 *
 * @param plaintextDataKey the data key, or {@code null} when the CMM returned none
 * @param algorithmSuite the DBE suite, or {@code null} when the CMM returned another suite
 * @param symmetricSigningKeys one per encrypted data key, in the same order
 * @param signingKey supplies the ECDSA signing key when the footer is signed; present only for a
 *     signing suite. It throws there if the materials manager's key can't be used, which is where
 *     Dafny first uses the key.
 */
public final class EncryptionMaterials {
  private final byte[] plaintextDataKey;
  private final AlgorithmSuite algorithmSuite;
  private final List<EncryptedDataKey> encryptedDataKeys;
  private final Map<String, byte[]> encryptionContext;
  private final Set<String> requiredEncryptionContextKeys;
  private final List<byte[]> symmetricSigningKeys;
  private final Supplier<PrivateKey> signingKey;

  public EncryptionMaterials(
      byte[] plaintextDataKey,
      AlgorithmSuite algorithmSuite,
      List<EncryptedDataKey> encryptedDataKeys,
      Map<String, byte[]> encryptionContext,
      Set<String> requiredEncryptionContextKeys,
      List<byte[]> symmetricSigningKeys,
      Supplier<PrivateKey> signingKey) {
    this.plaintextDataKey = plaintextDataKey;
    this.algorithmSuite = algorithmSuite;
    this.encryptedDataKeys = encryptedDataKeys;
    this.encryptionContext = encryptionContext;
    this.requiredEncryptionContextKeys = requiredEncryptionContextKeys;
    this.symmetricSigningKeys = symmetricSigningKeys;
    this.signingKey = signingKey;
  }

  public byte[] plaintextDataKey() {
    return plaintextDataKey;
  }

  public AlgorithmSuite algorithmSuite() {
    return algorithmSuite;
  }

  public List<EncryptedDataKey> encryptedDataKeys() {
    return encryptedDataKeys;
  }

  public Map<String, byte[]> encryptionContext() {
    return encryptionContext;
  }

  public Set<String> requiredEncryptionContextKeys() {
    return requiredEncryptionContextKeys;
  }

  public List<byte[]> symmetricSigningKeys() {
    return symmetricSigningKeys;
  }

  public Supplier<PrivateKey> signingKey() {
    return signingKey;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof EncryptionMaterials)) {
      return false;
    }
    EncryptionMaterials that = (EncryptionMaterials) other;
    return Objects.equals(plaintextDataKey, that.plaintextDataKey)
        && Objects.equals(algorithmSuite, that.algorithmSuite)
        && Objects.equals(encryptedDataKeys, that.encryptedDataKeys)
        && Objects.equals(encryptionContext, that.encryptionContext)
        && Objects.equals(requiredEncryptionContextKeys, that.requiredEncryptionContextKeys)
        && Objects.equals(symmetricSigningKeys, that.symmetricSigningKeys)
        && Objects.equals(signingKey, that.signingKey);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        plaintextDataKey,
        algorithmSuite,
        encryptedDataKeys,
        encryptionContext,
        requiredEncryptionContextKeys,
        symmetricSigningKeys,
        signingKey);
  }

  @Override
  public String toString() {
    return "EncryptionMaterials[plaintextDataKey="
        + plaintextDataKey
        + ", algorithmSuite="
        + algorithmSuite
        + ", encryptedDataKeys="
        + encryptedDataKeys
        + ", encryptionContext="
        + encryptionContext
        + ", requiredEncryptionContextKeys="
        + requiredEncryptionContextKeys
        + ", symmetricSigningKeys="
        + symmetricSigningKeys
        + ", signingKey="
        + signingKey
        + "]";
  }
}
