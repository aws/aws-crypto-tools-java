// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import software.amazon.awssdk.enhanced.dynamodb.AttributeConverter;
import software.amazon.awssdk.enhanced.dynamodb.IndexMetadata;
import software.amazon.awssdk.enhanced.dynamodb.KeyAttributeMetadata;
import software.amazon.awssdk.enhanced.dynamodb.TableMetadata;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * Builds an {@link ItemEncryptionSchema} from enhanced-client table schemas and their encryption
 * annotations or tags:
 *
 * <ul>
 *   <li>An attribute marked signOnly, signAndIncludeInEncryptionContext or doNothing gets that
 *       action. Marking one attribute with two actions fails.
 *   <li>An unmarked attribute that is a key of a secondary index is signOnly, because DynamoDB must
 *       read it; any other unmarked attribute is encryptAndSign.
 *   <li>The partition and sort keys take the schema's key action (see {@link
 *       Builder#signAndIncludePrimaryKeysInEncryptionContext(boolean)}).
 *   <li>Several schemas for one table (single-table design) must agree on the primary key and on
 *       every attribute they share.
 *   <li>Annotations on the attributes of a nested bean are not supported and fail, so they can't be
 *       silently ignored.
 * </ul>
 *
 * <p>Every check fails with {@link InvalidConfigurationException}.
 */
public final class EnhancedClientSchemas {

  private EnhancedClientSchemas() {}

  /**
   * A builder for the schema of one table, from the enhanced-client schemas of every item type
   * stored in it (more than one for a single-table design).
   *
   * @throws InvalidConfigurationException if no schema is given
   */
  public static Builder fromTableSchemas(TableSchema<?>... tableSchemas) {
    return fromTableSchemas(Arrays.asList(tableSchemas));
  }

  /** As {@link #fromTableSchemas(TableSchema...)}. */
  public static Builder fromTableSchemas(List<? extends TableSchema<?>> tableSchemas) {
    if (tableSchemas.isEmpty()) {
      throw configurationError("At least one table schema is required");
    }
    return new Builder(ImmutableCopies.list(tableSchemas));
  }

  public static final class Builder {

    private final List<? extends TableSchema<?>> tableSchemas;
    private String doNothingPrefix;
    private boolean signAndIncludePrimaryKeysInEncryptionContext;

    private Builder(List<? extends TableSchema<?>> tableSchemas) {
      this.tableSchemas = tableSchemas;
    }

    /** See {@link ItemEncryptionSchema.Builder#doNothingPrefix(String)}. */
    public Builder doNothingPrefix(String prefix) {
      this.doNothingPrefix = prefix;
      return this;
    }

    /**
     * See {@link
     * ItemEncryptionSchema.Builder#signAndIncludePrimaryKeysInEncryptionContext(boolean)}. Required
     * when any attribute is marked signAndIncludeInEncryptionContext.
     */
    public Builder signAndIncludePrimaryKeysInEncryptionContext(boolean include) {
      this.signAndIncludePrimaryKeysInEncryptionContext = include;
      return this;
    }

    /**
     * Builds the {@code ItemEncryptionSchema}.
     *
     * @throws InvalidConfigurationException if the schemas break one of the rules above
     */
    public ItemEncryptionSchema build() {
      CryptoAction keyAction =
          signAndIncludePrimaryKeysInEncryptionContext
              ? CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT
              : CryptoAction.SIGN_ONLY;
      String partitionKeyName = partitionKeyName();
      Optional<String> sortKeyName = sortKeyName();

      Map<String, CryptoAction> actions = new LinkedHashMap<>();
      for (TableSchema<?> schema : tableSchemas) {
        actionsFromSchema(schema, keyAction)
            .forEach(
                (name, action) -> {
                  CryptoAction previous = actions.putIfAbsent(name, action);
                  if (previous != null && previous != action) {
                    throw configurationError(
                        String.format(
                            "Attribute %s set to %s in one table and %s in another.",
                            name, previous, action));
                  }
                });
      }

      ItemEncryptionSchema.Builder builder =
          ItemEncryptionSchema.builder()
              .partitionKeyName(partitionKeyName)
              .signAndIncludePrimaryKeysInEncryptionContext(
                  signAndIncludePrimaryKeysInEncryptionContext)
              .doNothingPrefix(doNothingPrefix);
      sortKeyName.ifPresent(builder::sortKeyName);
      actions.forEach(
          (name, action) -> {
            if (name.equals(partitionKeyName) || sortKeyName.filter(name::equals).isPresent()) {
              return;
            }
            switch (action) {
              case ENCRYPT_AND_SIGN:
                builder.encryptAndSign(name);
                break;
              case SIGN_ONLY:
                builder.signOnly(name);
                break;
              case SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT:
                builder.signAndIncludeInEncryptionContext(name);
                break;
              case DO_NOTHING:
                builder.doNothing(name);
                break;
            }
          });
      return builder.build();
    }

    private String partitionKeyName() {
      String name = tableSchemas.get(0).tableMetadata().primaryPartitionKey();
      for (TableSchema<?> schema : tableSchemas) {
        String other = schema.tableMetadata().primaryPartitionKey();
        if (!name.equals(other)) {
          throw configurationError(
              String.format("Primary Key set to %s in one table and %s in another.", name, other));
        }
      }
      return name;
    }

    private Optional<String> sortKeyName() {
      Optional<String> name = tableSchemas.get(0).tableMetadata().primarySortKey();
      for (TableSchema<?> schema : tableSchemas) {
        Optional<String> other = schema.tableMetadata().primarySortKey();
        if (!name.equals(other)) {
          throw configurationError(
              String.format("Primary Key set to %s in one table and %s in another.", name, other));
        }
      }
      return name;
    }
  }

  private static Map<String, CryptoAction> actionsFromSchema(
      TableSchema<?> schema, CryptoAction keyAction) {
    String schemaName = schema.itemType().rawClass().getSimpleName();
    TableMetadata metadata = schema.tableMetadata();
    Set<String> signOnly = tagged(schema, EncryptionTag.SIGN_ONLY_KEY);
    Set<String> signAndInclude = tagged(schema, EncryptionTag.SIGN_AND_INCLUDE_KEY);
    Set<String> doNothing = tagged(schema, EncryptionTag.DO_NOTHING_KEY);
    Set<String> primaryKeys = new HashSet<>(metadata.primaryKeys());
    Set<String> indexKeys = indexKeys(metadata);

    Map<String, CryptoAction> actions = new LinkedHashMap<>();
    for (String name : schema.attributeNames()) {
      CryptoAction action;
      String usage;
      if (primaryKeys.contains(name)) {
        action = keyAction;
        usage = "a primary key";
      } else if (signOnly.contains(name)) {
        action = CryptoAction.SIGN_ONLY;
        usage = "@DynamoDbEncryptionSignOnly";
      } else if (signAndInclude.contains(name)) {
        action = CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT;
        usage = "@DynamoDbEncryptionSignAndIncludeInEncryptionContext";
      } else if (indexKeys.contains(name)) {
        action = CryptoAction.SIGN_ONLY;
        usage = "an index key";
      } else if (doNothing.contains(name)) {
        action = CryptoAction.DO_NOTHING;
        usage = "@DynamoDbEncryptionDoNothing";
      } else {
        action = CryptoAction.ENCRYPT_AND_SIGN;
        usage = null;
      }
      if (usage != null) {
        rejectOtherMarks(schemaName, name, usage, action, signOnly, signAndInclude, doNothing);
      }
      actions.put(name, action);
      rejectNestedTags(schema, name, schemaName + "." + name);
    }
    return actions;
  }

  // An attribute carries one action. A mark that agrees with the action it already has (a
  // signOnly mark on a signOnly key) is allowed, as in the Dafny-era support.
  private static void rejectOtherMarks(
      String schemaName,
      String name,
      String usage,
      CryptoAction action,
      Set<String> signOnly,
      Set<String> signAndInclude,
      Set<String> doNothing) {
    if (action != CryptoAction.SIGN_ONLY && signOnly.contains(name)) {
      throw usageError(schemaName, name, usage, "@DynamoDbEncryptionSignOnly");
    }
    if (action != CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT
        && signAndInclude.contains(name)) {
      throw usageError(
          schemaName, name, usage, "@DynamoDbEncryptionSignAndIncludeInEncryptionContext");
    }
    if (action != CryptoAction.DO_NOTHING && doNothing.contains(name)) {
      throw usageError(schemaName, name, usage, "@DynamoDbEncryptionDoNothing");
    }
  }

  private static InvalidConfigurationException configurationError(String message) {
    return InvalidConfigurationException.builder().message(message).build();
  }

  private static InvalidConfigurationException usageError(
      String schemaName, String name, String usage, String otherUsage) {
    return configurationError(
        String.format(
            "Attribute %s of table %s is used as both %s and %s.",
            name, schemaName, usage, otherUsage));
  }

  private static Set<String> indexKeys(TableMetadata metadata) {
    Set<String> keys = new HashSet<>();
    for (IndexMetadata index : metadata.indices()) {
      index.partitionKey().map(KeyAttributeMetadata::name).ifPresent(keys::add);
      index.sortKey().map(KeyAttributeMetadata::name).ifPresent(keys::add);
    }
    return keys;
  }

  // The tags store their names as Set<String> (EncryptionTag), so the raw Set read is safe.
  @SuppressWarnings("unchecked")
  private static Set<String> tagged(TableSchema<?> schema, String key) {
    return schema
        .tableMetadata()
        .customMetadataObject(key, Set.class)
        .map(set -> (Set<String>) set)
        .orElse(Collections.emptySet());
  }

  // Marks on a nested bean's attributes would be ignored, because only top-level attributes get
  // actions, so they fail instead. Attributes of a flattened bean are top-level and are honored.
  private static void rejectNestedTags(TableSchema<?> schema, String attribute, String path) {
    AttributeConverter<?> converter = schema.converterForAttribute(attribute);
    if (converter == null || converter.type() == null) {
      return;
    }
    Optional<? extends TableSchema<?>> nested = converter.type().tableSchema();
    if (!nested.isPresent()) {
      return;
    }
    TableSchema<?> nestedSchema = nested.get();
    for (String key :
        Arrays.asList(
            EncryptionTag.SIGN_ONLY_KEY,
            EncryptionTag.SIGN_AND_INCLUDE_KEY,
            EncryptionTag.DO_NOTHING_KEY)) {
      Set<String> names = tagged(nestedSchema, key);
      if (!names.isEmpty()) {
        throw configurationError(
            String.format(
                "Detected DynamoDbEncryption Tag %s on a nested attribute with Path %s.%s. "
                    + "This is NOT Supported at this time!",
                key, path, names.iterator().next()));
      }
    }
    for (String nestedAttribute : nestedSchema.attributeNames()) {
      rejectNestedTags(nestedSchema, nestedAttribute, path + "." + nestedAttribute);
    }
  }
}
