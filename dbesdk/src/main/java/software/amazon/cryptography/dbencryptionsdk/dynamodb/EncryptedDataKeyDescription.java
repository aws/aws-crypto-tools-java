// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.HeaderDataKeys;

/**
 * What an encrypted item's header says about one of its encrypted data keys: which key provider
 * wrapped it and, for the AWS KMS keyrings, which key. It holds no key material, and reading it
 * needs no keyring and no network call. Read the descriptions of a stored item with {@link
 * #fromItem}, of its header bytes with {@link #fromHeader}, or from {@link
 * NoMatchingDataKeyException#encryptedDataKeys()} when an item could not be decrypted.
 */
public final class EncryptedDataKeyDescription implements Serializable {

  private static final long serialVersionUID = 1L;

  private static final String HEADER_ATTRIBUTE = "aws_dbe_head";
  private static final String AWS_KMS = "aws-kms";
  private static final String AWS_KMS_HIERARCHY = "aws-kms-hierarchy";

  private final String keyProviderId;
  private final String keyProviderInfo;
  private final String branchKeyVersion;

  private EncryptedDataKeyDescription(
      String keyProviderId, String keyProviderInfo, String branchKeyVersion) {
    this.keyProviderId = keyProviderId;
    this.keyProviderInfo = keyProviderInfo;
    this.branchKeyVersion = branchKeyVersion;
  }

  /**
   * The encrypted data keys of {@code item}, an item as the DB-ESDK stored it, in the order its
   * header lists them.
   *
   * @throws MissingEncryptionAttributesException if the item has no {@code aws_dbe_head} attribute
   * @throws MalformedHeaderOrFooterException if {@code aws_dbe_head} is not a binary value or not a
   *     header the DB-ESDK wrote
   */
  public static List<EncryptedDataKeyDescription> fromItem(Map<String, AttributeValue> item) {
    Objects.requireNonNull(item, "item");
    AttributeValue header = item.get(HEADER_ATTRIBUTE);
    if (header == null) {
      throw MissingEncryptionAttributesException.builder()
          .message("Header not found in the DynamoDB item.")
          .build();
    }
    if (header.b() == null) {
      throw MalformedHeaderOrFooterException.builder()
          .message("The " + HEADER_ATTRIBUTE + " attribute is not a binary value.")
          .build();
    }
    // The header is only read, so its bytes need no copy.
    return fromHeader(header.b().asByteArrayUnsafe());
  }

  /**
   * The encrypted data keys in {@code header}, the binary value of an item's {@code aws_dbe_head}
   * attribute, in the order it lists them. The header's commitment is not checked.
   *
   * @throws MalformedHeaderOrFooterException if {@code header} is not a header the DB-ESDK wrote
   */
  public static List<EncryptedDataKeyDescription> fromHeader(byte[] header) {
    Objects.requireNonNull(header, "header");
    List<HeaderDataKeys.Described> described = HeaderDataKeys.describe(header);
    List<EncryptedDataKeyDescription> descriptions = new ArrayList<>(described.size());
    for (HeaderDataKeys.Described dataKey : described) {
      descriptions.add(
          new EncryptedDataKeyDescription(
              dataKey.keyProviderId(), dataKey.keyProviderInfo(), dataKey.branchKeyVersion()));
    }
    return Collections.unmodifiableList(descriptions);
  }

  /**
   * The key provider ID, such as {@code aws-kms}, {@code aws-kms-hierarchy} or a raw keyring's
   * namespace.
   */
  public String keyProviderId() {
    return keyProviderId;
  }

  /** Whether the key provider ID starts with {@code aws-kms}, as every AWS KMS keyring's does. */
  public boolean hasAwsKmsKeyProviderId() {
    return keyProviderId.startsWith(AWS_KMS);
  }

  /** Whether the key provider ID is {@code aws-kms-hierarchy}, the hierarchical keyring's. */
  public boolean hasAwsKmsHierarchyKeyProviderId() {
    return keyProviderId.equals(AWS_KMS_HIERARCHY);
  }

  /**
   * The key provider info, such as the KMS key ARN or the branch key ID; present exactly when
   * {@link #hasAwsKmsKeyProviderId()}.
   */
  public Optional<String> keyProviderInfo() {
    return Optional.ofNullable(keyProviderInfo);
  }

  /**
   * The key provider info, under the name the hierarchical keyring gives it. It is a branch key ID
   * only when {@link #hasAwsKmsHierarchyKeyProviderId()}; for the other AWS KMS keyrings it is the
   * same value as {@link #keyProviderInfo()}.
   */
  public Optional<String> branchKeyId() {
    return Optional.ofNullable(keyProviderInfo);
  }

  /**
   * The version of the branch key that wrapped the data key; present exactly when {@link
   * #hasAwsKmsHierarchyKeyProviderId()}.
   */
  public Optional<String> branchKeyVersion() {
    return Optional.ofNullable(branchKeyVersion);
  }

  @Override
  public boolean equals(Object other) {
    if (!(other instanceof EncryptedDataKeyDescription)) {
      return false;
    }
    EncryptedDataKeyDescription that = (EncryptedDataKeyDescription) other;
    return (keyProviderId.equals(that.keyProviderId)
        && Objects.equals(keyProviderInfo, that.keyProviderInfo)
        && Objects.equals(branchKeyVersion, that.branchKeyVersion));
  }

  @Override
  public int hashCode() {
    return Objects.hash(keyProviderId, keyProviderInfo, branchKeyVersion);
  }

  @Override
  public String toString() {
    return ("EncryptedDataKeyDescription(keyProviderId="
        + keyProviderId
        + (keyProviderInfo == null ? "" : ", keyProviderInfo=" + keyProviderInfo)
        + (branchKeyVersion == null ? "" : ", branchKeyVersion=" + branchKeyVersion)
        + ")");
  }
}
