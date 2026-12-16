// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * One table's transforms configuration: the names that identify its primary
 * key, its plaintext policy, its attribute actions, and the item cryptor that
 * encrypts/decrypts its items. Mirrors the Dafny transforms internal
 * {@code TableConfig}.
 *
 * <p>A table with no {@code search} config makes every beacon-support step a
 * no-op; a table with a {@code search} config runs the beacon write path.
 */
final class TableConfig {

  private final String logicalTableName;
  private final String partitionKeyName;
  private final Optional<String> sortKeyName;
  private final PlaintextOverride plaintextOverride;
  private final Map<String, CryptoAction> attributeActionsOnEncrypt;
  private final ItemCryptor itemCryptor;
  private final Optional<SearchInfo> search;

  private TableConfig(Builder builder) {
    this.logicalTableName =
      Objects.requireNonNull(builder.logicalTableName, "logicalTableName");
    this.partitionKeyName =
      Objects.requireNonNull(builder.partitionKeyName, "partitionKeyName");
    this.sortKeyName = Optional.ofNullable(builder.sortKeyName);
    this.plaintextOverride =
      Objects.requireNonNull(builder.plaintextOverride, "plaintextOverride");
    this.attributeActionsOnEncrypt =
      ImmutableCopies.map(
        Objects.requireNonNull(
          builder.attributeActionsOnEncrypt,
          "attributeActionsOnEncrypt"
        )
      );
    this.itemCryptor =
      Objects.requireNonNull(builder.itemCryptor, "itemCryptor");
    this.search = Optional.ofNullable(builder.search);
  }

  String logicalTableName() {
    return logicalTableName;
  }

  String partitionKeyName() {
    return partitionKeyName;
  }

  Optional<String> sortKeyName() {
    return sortKeyName;
  }

  PlaintextOverride plaintextOverride() {
    return plaintextOverride;
  }

  Map<String, CryptoAction> attributeActionsOnEncrypt() {
    return attributeActionsOnEncrypt;
  }

  ItemCryptor itemCryptor() {
    return itemCryptor;
  }

  /** The table's searchable-encryption write path, if beacons are configured. */
  Optional<SearchInfo> search() {
    return search;
  }

  static Builder builder() {
    return new Builder();
  }

  static final class Builder {

    private String logicalTableName;
    private String partitionKeyName;
    private String sortKeyName;
    private PlaintextOverride plaintextOverride;
    private Map<String, CryptoAction> attributeActionsOnEncrypt;
    private ItemCryptor itemCryptor;
    private SearchInfo search;

    Builder logicalTableName(String logicalTableName) {
      this.logicalTableName = logicalTableName;
      return this;
    }

    Builder partitionKeyName(String partitionKeyName) {
      this.partitionKeyName = partitionKeyName;
      return this;
    }

    Builder sortKeyName(String sortKeyName) {
      this.sortKeyName = sortKeyName;
      return this;
    }

    Builder plaintextOverride(PlaintextOverride plaintextOverride) {
      this.plaintextOverride = plaintextOverride;
      return this;
    }

    Builder attributeActionsOnEncrypt(
      Map<String, CryptoAction> attributeActionsOnEncrypt
    ) {
      this.attributeActionsOnEncrypt = attributeActionsOnEncrypt;
      return this;
    }

    Builder itemCryptor(ItemCryptor itemCryptor) {
      this.itemCryptor = itemCryptor;
      return this;
    }

    Builder search(SearchInfo search) {
      this.search = search;
      return this;
    }

    TableConfig build() {
      return new TableConfig(this);
    }
  }
}
