// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;
import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * What an encrypted item's header says, as the item encryptor wrote it on encrypt or read it on
 * decrypt. Immutable. {@code toString} names the suite and the signed attributes but no values,
 * because the encryption contexts hold key attribute values.
 */
public final class ParsedHeader {

  private final Map<String, CryptoAction> signedAttributeActions;
  private final DbeAlgorithmSuite algorithmSuite;
  private final List<EncryptedDataKey> encryptedDataKeys;
  private final EncryptionContext storedEncryptionContext;
  private final EncryptionContext encryptionContext;
  private final Map<String, AttributeValue> selectorContext;

  private ParsedHeader(Builder builder) {
    this.signedAttributeActions =
        ImmutableCopies.map(
            Objects.requireNonNull(builder.signedAttributeActions, "signedAttributeActions"));
    this.algorithmSuite = Objects.requireNonNull(builder.algorithmSuite, "algorithmSuite");
    this.encryptedDataKeys =
        ImmutableCopies.list(
            Objects.requireNonNull(builder.encryptedDataKeys, "encryptedDataKeys"));
    this.storedEncryptionContext =
        Objects.requireNonNull(builder.storedEncryptionContext, "storedEncryptionContext");
    this.encryptionContext = Objects.requireNonNull(builder.encryptionContext, "encryptionContext");
    this.selectorContext =
        ImmutableCopies.map(Objects.requireNonNull(builder.selectorContext, "selectorContext"));
  }

  /** A builder with no fields set; every field is required. */
  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this header's values. */
  public Builder toBuilder() {
    return new Builder()
        .signedAttributeActions(signedAttributeActions)
        .algorithmSuite(algorithmSuite)
        .encryptedDataKeys(encryptedDataKeys)
        .storedEncryptionContext(storedEncryptionContext)
        .encryptionContext(encryptionContext)
        .selectorContext(selectorContext);
  }

  /**
   * The action each signed attribute had when the item was encrypted. Attributes that were left
   * unsigned (doNothing) are absent.
   */
  public Map<String, CryptoAction> signedAttributeActions() {
    return signedAttributeActions;
  }

  /** The algorithm suite the item was encrypted with. */
  public DbeAlgorithmSuite algorithmSuite() {
    return algorithmSuite;
  }

  /** The encrypted data keys stored in the header. */
  public List<EncryptedDataKey> encryptedDataKeys() {
    return encryptedDataKeys;
  }

  /** The part of the encryption context written in the header. */
  public EncryptionContext storedEncryptionContext() {
    return storedEncryptionContext;
  }

  /**
   * The full encryption context: the stored part plus any entries that a required encryption
   * context CMM kept out of the header.
   */
  public EncryptionContext encryptionContext() {
    return encryptionContext;
  }

  /**
   * The encryption context as a branch key ID supplier sees it: the item's primary key, and, for an
   * item whose context has signAndIncludeInEncryptionContext attributes, those attributes and the
   * {@code aws_dbe_table_name}, {@code aws_dbe_partition_name} and {@code aws_dbe_sort_name}
   * entries.
   */
  public Map<String, AttributeValue> selectorContext() {
    return selectorContext;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof ParsedHeader)) {
      return false;
    }
    ParsedHeader other = (ParsedHeader) o;
    return (signedAttributeActions.equals(other.signedAttributeActions)
        && algorithmSuite == other.algorithmSuite
        && encryptedDataKeys.equals(other.encryptedDataKeys)
        && Objects.equals(storedEncryptionContext, other.storedEncryptionContext)
        && Objects.equals(encryptionContext, other.encryptionContext)
        && selectorContext.equals(other.selectorContext));
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        signedAttributeActions,
        algorithmSuite,
        encryptedDataKeys,
        storedEncryptionContext,
        encryptionContext,
        selectorContext);
  }

  @Override
  public String toString() {
    return ("ParsedHeader(algorithmSuite="
        + algorithmSuite
        + ", encryptedDataKeys="
        + encryptedDataKeys.size()
        + ", signedAttributes="
        + new TreeSet<>(signedAttributeActions.keySet())
        + ")");
  }

  /** Builds a {@link ParsedHeader}. */
  public static final class Builder {

    private Map<String, CryptoAction> signedAttributeActions;
    private DbeAlgorithmSuite algorithmSuite;
    private List<EncryptedDataKey> encryptedDataKeys;
    private EncryptionContext storedEncryptionContext;
    private EncryptionContext encryptionContext;
    private Map<String, AttributeValue> selectorContext;

    private Builder() {}

    public Builder signedAttributeActions(Map<String, CryptoAction> signedAttributeActions) {
      this.signedAttributeActions = signedAttributeActions;
      return this;
    }

    public Builder algorithmSuite(DbeAlgorithmSuite algorithmSuite) {
      this.algorithmSuite = algorithmSuite;
      return this;
    }

    public Builder encryptedDataKeys(List<EncryptedDataKey> encryptedDataKeys) {
      this.encryptedDataKeys = encryptedDataKeys;
      return this;
    }

    public Builder storedEncryptionContext(EncryptionContext storedEncryptionContext) {
      this.storedEncryptionContext = storedEncryptionContext;
      return this;
    }

    public Builder encryptionContext(EncryptionContext encryptionContext) {
      this.encryptionContext = encryptionContext;
      return this;
    }

    public Builder selectorContext(Map<String, AttributeValue> selectorContext) {
      this.selectorContext = selectorContext;
      return this;
    }

    /**
     * Builds the {@code ParsedHeader}.
     *
     * @throws NullPointerException if a field is unset
     */
    public ParsedHeader build() {
      return new ParsedHeader(this);
    }
  }
}
