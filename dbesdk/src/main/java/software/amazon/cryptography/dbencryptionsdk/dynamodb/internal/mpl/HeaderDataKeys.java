// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.materialproviders.AlgorithmSuite;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.internal.EdkWrapping;
import software.amazon.cryptography.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.structuredencryption.wire.Header;
import software.amazon.cryptography.structuredencryption.wire.PartialHeader;

/**
 * Not public API. Reads what a header says about its encrypted data keys, as Dafny's
 * GetEncryptedDataKeyDescription does, for {@code EncryptedDataKeyDescription}.
 */
public final class HeaderDataKeys {

  /**
   * One encrypted data key's provider ID and, for the AWS KMS keyrings, its key; null when absent.
   */
  public static final class Described {
    private final String keyProviderId;
    private final String keyProviderInfo;
    private final String branchKeyVersion;

    public Described(String keyProviderId, String keyProviderInfo, String branchKeyVersion) {
      this.keyProviderId = keyProviderId;
      this.keyProviderInfo = keyProviderInfo;
      this.branchKeyVersion = branchKeyVersion;
    }

    public String keyProviderId() {
      return keyProviderId;
    }

    public String keyProviderInfo() {
      return keyProviderInfo;
    }

    public String branchKeyVersion() {
      return branchKeyVersion;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Described)) {
        return false;
      }
      Described that = (Described) other;
      return Objects.equals(keyProviderId, that.keyProviderId)
          && Objects.equals(keyProviderInfo, that.keyProviderInfo)
          && Objects.equals(branchKeyVersion, that.branchKeyVersion);
    }

    @Override
    public int hashCode() {
      return Objects.hash(keyProviderId, keyProviderInfo, branchKeyVersion);
    }

    @Override
    public String toString() {
      return "Described[keyProviderId="
          + keyProviderId
          + ", keyProviderInfo="
          + keyProviderInfo
          + ", branchKeyVersion="
          + branchKeyVersion
          + "]";
    }
  }

  private static final String AWS_KMS = "aws-kms";
  private static final String AWS_KMS_HIERARCHY = "aws-kms-hierarchy";
  // The hierarchical keyring's wrapped key is salt (16 bytes), IV (12), then the branch key
  // version UUID (16).
  private static final int BRANCH_KEY_VERSION_OFFSET = 16 + 12;
  private static final int BRANCH_KEY_VERSION_END = BRANCH_KEY_VERSION_OFFSET + 16;

  private HeaderDataKeys() {}

  /** The data keys of {@code header}, in its order. The commitment is not checked. */
  public static List<Described> describe(byte[] header) {
    PartialHeader parsed;
    try {
      parsed = Header.deserialize(header);
    } catch (StructuredEncryptionException e) {
      throw MplFailures.fromStructuredEncryption(e);
    }
    AlgorithmSuite suite =
        parsed.flavor() == 0
            ? DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384
            : DbeAlgorithmSuite
                .ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384;
    List<Described> described = new ArrayList<>(parsed.dataKeys().size());
    for (EncryptedDataKey dataKey : parsed.dataKeys()) {
      described.add(describeDataKey(dataKey, suite));
    }
    return described;
  }

  // Only the AWS KMS keyrings, whose provider IDs start with "aws-kms", write a provider info that
  // is text; only the hierarchical keyring's ciphertext carries a branch key version.
  private static Described describeDataKey(EncryptedDataKey dataKey, AlgorithmSuite suite) {
    // Header.deserialize has already rejected a provider ID that is not UTF-8.
    String keyProviderId = new String(dataKey.keyProviderId(), StandardCharsets.UTF_8);
    if (!keyProviderId.startsWith(AWS_KMS)) {
      return new Described(keyProviderId, null, null);
    }
    String keyProviderInfo = utf8(dataKey.keyProviderInfo());
    String branchKeyVersion =
        keyProviderId.equals(AWS_KMS_HIERARCHY) ? branchKeyVersion(dataKey, suite) : null;
    return new Described(keyProviderId, keyProviderInfo, branchKeyVersion);
  }

  private static String branchKeyVersion(EncryptedDataKey dataKey, AlgorithmSuite suite) {
    byte[] wrapped;
    try {
      wrapped = EdkWrapping.providerWrappedMaterial(dataKey.ciphertext(), suite);
    } catch (MaterialProvidersException e) {
      throw MplFailures.fromMpl(e);
    }
    if (wrapped.length < BRANCH_KEY_VERSION_END) {
      throw MalformedHeaderOrFooterException.builder()
          .message("Incorrect ciphertext structure length.")
          .build();
    }
    ByteBuffer version =
        ByteBuffer.wrap(
            wrapped, BRANCH_KEY_VERSION_OFFSET, BRANCH_KEY_VERSION_END - BRANCH_KEY_VERSION_OFFSET);
    return new UUID(version.getLong(), version.getLong()).toString();
  }

  private static String utf8(byte[] bytes) {
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes))
          .toString();
    } catch (CharacterCodingException e) {
      throw MalformedHeaderOrFooterException.builder()
          .message("An encrypted data key's key provider info is not valid UTF-8.")
          .build();
    }
  }
}
