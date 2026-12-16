// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * How each attribute of an item is protected: the table's primary key names, the action for each
 * other attribute, and which attributes are left out of the signature.
 *
 * <p>Leave the partition and sort keys out of the action lists. The schema gives them
 * {@code SIGN_ONLY}, or {@code SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT} when
 * {@link Builder#signAndIncludePrimaryKeysInEncryptionContext(boolean)} is set, which is the only
 * action the item encryptor accepts for them. A key named in a list keeps that action instead, and
 * the item encryptor then rejects any action other than the one above.
 *
 * <p>An attribute named with {@link Builder#doNothing(String...)} gets the {@code DO_NOTHING}
 * action and is also an allowed-unsigned attribute, because the item encryptor accepts
 * {@code DO_NOTHING} only for those. An attribute whose name starts with the
 * {@link Builder#doNothingPrefix(String) prefix} is unsigned without being listed.
 */
public final class ItemEncryptionSchema {

  private final String partitionKeyName;
  private final String sortKeyName;
  private final Map<String, CryptoAction> attributeActionsOnEncrypt;
  private final String doNothingPrefix;
  // The actions the builder was given. toBuilder() hands them back, so that a copy derives the
  // key actions the same way the original builder did.
  private final Map<String, CryptoAction> configuredActions;
  private final boolean signAndIncludePrimaryKeysInEncryptionContext;

  private ItemEncryptionSchema(Builder builder) {
    this.partitionKeyName = builder.partitionKeyName;
    this.sortKeyName = builder.sortKeyName;
    this.doNothingPrefix = builder.doNothingPrefix;
    this.configuredActions = Collections.unmodifiableMap(new LinkedHashMap<>(builder.actions));
    this.signAndIncludePrimaryKeysInEncryptionContext = builder.signAndIncludePrimaryKeysInEncryptionContext;

    CryptoAction keyAction = signAndIncludePrimaryKeysInEncryptionContext
      ? CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT
      : CryptoAction.SIGN_ONLY;
    Map<String, CryptoAction> actions = new LinkedHashMap<>();
    actions.put(partitionKeyName, keyAction);
    if (sortKeyName != null) {
      actions.put(sortKeyName, keyAction);
    }
    actions.putAll(configuredActions);
    this.attributeActionsOnEncrypt = Collections.unmodifiableMap(actions);
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * A builder holding this schema's values: the key names, the prefix, the actions as they were
   * configured, and whether the keys are signed into the encryption context.
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.partitionKeyName = partitionKeyName;
    builder.sortKeyName = sortKeyName;
    builder.actions.putAll(configuredActions);
    builder.doNothingPrefix = doNothingPrefix;
    builder.signAndIncludePrimaryKeysInEncryptionContext = signAndIncludePrimaryKeysInEncryptionContext;
    return builder;
  }

  /** The partition key attribute name. */
  public String partitionKeyName() {
    return partitionKeyName;
  }

  /** The sort key attribute name; empty when the table has none. */
  public Optional<String> sortKeyName() {
    return Optional.ofNullable(sortKeyName);
  }

  /** The prefix set with {@link Builder#doNothingPrefix(String)}; empty when unset. */
  public Optional<String> doNothingPrefix() {
    return Optional.ofNullable(doNothingPrefix);
  }

  /**
   * The action for every attribute this schema configures: the partition and sort keys first,
   * then the other attributes in the order they were configured. Unmodifiable; configure a schema
   * through its builder.
   */
  public Map<String, CryptoAction> attributeActionsOnEncrypt() {
    return attributeActionsOnEncrypt;
  }

  /**
   * Equal when the key names, the prefixes and the {@linkplain #attributeActionsOnEncrypt() actions}
   * are equal, the actions compared as a map, without their order. The actions are compared as
   * resolved, so a key given its action by
   * {@link Builder#signAndIncludePrimaryKeysInEncryptionContext(boolean)} or by default equals one
   * listed with the same action.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof ItemEncryptionSchema)) {
      return false;
    }
    ItemEncryptionSchema other = (ItemEncryptionSchema) o;
    return (
      partitionKeyName.equals(other.partitionKeyName) &&
      Objects.equals(sortKeyName, other.sortKeyName) &&
      Objects.equals(doNothingPrefix, other.doNothingPrefix) &&
      attributeActionsOnEncrypt.equals(other.attributeActionsOnEncrypt)
    );
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + partitionKeyName.hashCode();
    hashCode = 31 * hashCode + Objects.hashCode(sortKeyName);
    hashCode = 31 * hashCode + Objects.hashCode(doNothingPrefix);
    hashCode = 31 * hashCode + attributeActionsOnEncrypt.hashCode();
    return hashCode;
  }

  /** Lists the resolved actions in attribute-name order, so equal schemas print alike. */
  @Override
  public String toString() {
    return ModelToString
      .of("ItemEncryptionSchema")
      .add("partitionKeyName", partitionKeyName)
      .add("sortKeyName", sortKeyName)
      .add("attributeActionsOnEncrypt", new TreeMap<>(attributeActionsOnEncrypt))
      .add("doNothingPrefix", doNothingPrefix)
      .build();
  }

  /** Builds an {@link ItemEncryptionSchema}; the partition key name is required. */
  public static final class Builder {

    private String partitionKeyName;
    private String sortKeyName;
    private final Map<String, CryptoAction> actions = new LinkedHashMap<>();
    private String doNothingPrefix;
    private boolean signAndIncludePrimaryKeysInEncryptionContext;

    private Builder() {}

    public Builder partitionKeyName(String partitionKeyName) {
      this.partitionKeyName = partitionKeyName;
      return this;
    }

    public Builder sortKeyName(String sortKeyName) {
      this.sortKeyName = sortKeyName;
      return this;
    }

    public Builder encryptAndSign(String... attributeNames) {
      return encryptAndSign(Arrays.asList(attributeNames));
    }

    public Builder encryptAndSign(Collection<String> attributeNames) {
      return add(attributeNames, CryptoAction.ENCRYPT_AND_SIGN);
    }

    public Builder signOnly(String... attributeNames) {
      return signOnly(Arrays.asList(attributeNames));
    }

    public Builder signOnly(Collection<String> attributeNames) {
      return add(attributeNames, CryptoAction.SIGN_ONLY);
    }

    public Builder signAndIncludeInEncryptionContext(String... attributeNames) {
      return signAndIncludeInEncryptionContext(Arrays.asList(attributeNames));
    }

    public Builder signAndIncludeInEncryptionContext(
      Collection<String> attributeNames
    ) {
      return add(
        attributeNames,
        CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT
      );
    }

    public Builder doNothing(String... attributeNames) {
      return doNothing(Arrays.asList(attributeNames));
    }

    public Builder doNothing(Collection<String> attributeNames) {
      return add(attributeNames, CryptoAction.DO_NOTHING);
    }

    /** Every attribute whose name starts with {@code prefix} is unsigned without being listed. */
    public Builder doNothingPrefix(String prefix) {
      this.doNothingPrefix = prefix;
      return this;
    }

    /**
     * Sign the partition and sort keys with {@code SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT} instead
     * of {@code SIGN_ONLY}. Required when any attribute uses that action.
     */
    public Builder signAndIncludePrimaryKeysInEncryptionContext(boolean include) {
      this.signAndIncludePrimaryKeysInEncryptionContext = include;
      return this;
    }

    public ItemEncryptionSchema build() {
      Objects.requireNonNull(partitionKeyName, "partitionKeyName is required");
      return new ItemEncryptionSchema(this);
    }

    // A schema keeps one action per attribute, as the Dafny attribute-action map does, so naming
    // an attribute under two different actions is a caller error rather than last-one-wins.
    // The names are checked before any is added, so a rejected call leaves the builder unchanged.
    private Builder add(Collection<String> attributeNames, CryptoAction action) {
      for (String name : attributeNames) {
        Objects.requireNonNull(name, "attribute name");
        CryptoAction previous = actions.get(name);
        if (previous != null && previous != action) {
          throw InvalidConfigurationException
            .builder()
            .message("Attribute " + name + " is given both " + previous + " and " + action)
            .build();
        }
      }
      for (String name : attributeNames) {
        actions.put(name, action);
      }
      return this;
    }
  }
}
