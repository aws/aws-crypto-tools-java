// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconConfigConverter;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.QueryCount;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.Keyring;

/**
 * How one DynamoDB table's items are encrypted: the physical table name it applies to, the logical
 * table name bound into each item, the item schema, and where materials come from.
 *
 * <p>Set exactly one of a keyring and a CMM. That check and the schema checks run when an
 * interceptor or transforms client is built from this configuration, not by {@link
 * Builder#build()}.
 */
public final class DynamoDbTableEncryptionConfig {

  private static final String PARTITION_VALUE = ":aws_dbe_partition";

  private final String tableName;
  // As set on the builder; null when it defaults to the table name.
  private final String logicalTableName;
  private final ItemEncryptionSchema schema;
  private final Keyring keyring;
  private final CryptographicMaterialsManager cmm;
  private final DbeAlgorithmSuite algorithmSuite;
  private final PlaintextOverride plaintextOverride;
  private final BeaconConfig beaconConfig;

  private DynamoDbTableEncryptionConfig(Builder builder) {
    this.tableName = Required.value(builder.tableName, "tableName");
    this.logicalTableName = builder.logicalTableName;
    this.schema = Required.value(builder.schema, "schema");
    this.keyring = builder.keyring;
    this.cmm = builder.cmm;
    this.algorithmSuite = builder.algorithmSuite;
    this.plaintextOverride = builder.plaintextOverride;
    this.beaconConfig = builder.beaconConfig;
  }

  /** A builder with no table, schema or materials, and plaintext reads and writes forbidden. */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * A builder holding this configuration's values. A logical table name that defaulted to the table
   * name stays a default, so changing the copy's table name changes it too.
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.tableName = tableName;
    builder.logicalTableName = logicalTableName;
    builder.schema = schema;
    builder.keyring = keyring;
    builder.cmm = cmm;
    builder.algorithmSuite = algorithmSuite;
    builder.plaintextOverride = plaintextOverride;
    builder.beaconConfig = beaconConfig;
    return builder;
  }

  /** The physical table name that requests name. */
  public String tableName() {
    return tableName;
  }

  /** The name bound into each item; the table name when none was set. */
  public String logicalTableName() {
    return logicalTableName != null ? logicalTableName : tableName;
  }

  /** Which attributes are encrypted, signed, or left alone, and the primary key. */
  public ItemEncryptionSchema schema() {
    return schema;
  }

  /** The keyring; empty when a CMM was set instead. */
  public Optional<Keyring> keyring() {
    return Optional.ofNullable(keyring);
  }

  /** The CMM; empty when a keyring was set instead. */
  public Optional<CryptographicMaterialsManager> cmm() {
    return Optional.ofNullable(cmm);
  }

  /** The suite to encrypt with; empty when the materials manager's default is used. */
  public Optional<DbeAlgorithmSuite> algorithmSuite() {
    return Optional.ofNullable(algorithmSuite);
  }

  /** Whether plaintext writes or reads are allowed. */
  public PlaintextOverride plaintextOverride() {
    return plaintextOverride;
  }

  /** The table's beacons; empty when the table has no searchable encryption. */
  public Optional<BeaconConfig> beaconConfig() {
    return Optional.ofNullable(beaconConfig);
  }

  /**
   * The queries that together read every partition of the beacons {@code query}'s key condition
   * compares values against: one for each partition number from 0 to the {@linkplain
   * software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms#numberOfQueries
   * number of queries} - 1, each {@code query} with that number in {@code :aws_dbe_partition}. Send
   * each one and combine the results. Makes no DynamoDB call and doesn't call the key store.
   *
   * <p>With no beacon configuration the list holds {@code query} itself. With a maximum of one
   * partition it does too, after the key condition is checked as {@code numberOfQueries} checks it.
   * Otherwise every query names a partition, even when one query is enough.
   *
   * @param query a query on this configuration's table, without {@code :aws_dbe_partition}
   * @return an unmodifiable list, in partition order
   * @throws NullPointerException if {@code query} is null
   * @throws ValidationException if the query names another table, or already holds {@code
   *     :aws_dbe_partition}
   * @throws UnsupportedRequestException if the key condition is over 4096 characters or uses a
   *     value the query's values don't hold
   * @throws InvalidConfigurationException if the beacon configuration doesn't fit the schema, as an
   *     interceptor built from this configuration would report
   */
  public List<QueryRequest> partitionQueries(QueryRequest query) {
    Objects.requireNonNull(query, "query");
    if (!tableName.equals(query.tableName())) {
      throw ValidationException.builder()
          .message("No table configuration for table " + query.tableName())
          .build();
    }
    if (beaconConfig == null) {
      return Collections.singletonList(query);
    }
    Map<String, AttributeValue> values =
        query.hasExpressionAttributeValues() ? query.expressionAttributeValues() : null;
    if (values != null && values.containsKey(PARTITION_VALUE)) {
      throw ValidationException.builder()
          .message(
              "The query already holds "
                  + PARTITION_VALUE
                  + "; partitionQueries adds it to each query it returns.")
          .build();
    }
    BeaconVersion beacons = BeaconConfigConverter.beaconVersion(this).get();
    int maximum = beaconConfig.maximumNumberOfPartitions();
    int queries =
        QueryCount.numberOfQueries(beacons, maximum, query.keyConditionExpression(), values);
    if (maximum <= 1) {
      return Collections.singletonList(query);
    }
    // The request builder copies the map it is given, so one map serves every partition.
    Map<String, AttributeValue> withPartition =
        values == null ? new LinkedHashMap<>() : new LinkedHashMap<>(values);
    List<QueryRequest> partitioned = new ArrayList<>(queries);
    for (int partition = 0; partition < queries; partition++) {
      withPartition.put(PARTITION_VALUE, AttributeValue.fromN(Integer.toString(partition)));
      partitioned.add(query.toBuilder().expressionAttributeValues(withPartition).build());
    }
    return Collections.unmodifiableList(partitioned);
  }

  /**
   * Equal when the table names, {@linkplain #logicalTableName() logical table names}, schemas,
   * algorithm suites, plaintext overrides and beacon configurations are equal, and the keyring and
   * CMM are the same objects, or both unset. The logical table name is compared as resolved, so one
   * that defaults to the table name equals one set to the table name. Materials providers have no
   * value equality of their own, so they compare by identity.
   */
  // The keyring and CMM compare by identity on purpose, as documented above.
  @SuppressWarnings("ReferenceEquality")
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof DynamoDbTableEncryptionConfig)) {
      return false;
    }
    DynamoDbTableEncryptionConfig other = (DynamoDbTableEncryptionConfig) o;
    return (tableName.equals(other.tableName)
        && logicalTableName().equals(other.logicalTableName())
        && schema.equals(other.schema)
        && keyring == other.keyring
        && cmm == other.cmm
        && algorithmSuite == other.algorithmSuite
        && plaintextOverride == other.plaintextOverride
        && Objects.equals(beaconConfig, other.beaconConfig));
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + tableName.hashCode();
    hashCode = 31 * hashCode + logicalTableName().hashCode();
    hashCode = 31 * hashCode + schema.hashCode();
    hashCode = 31 * hashCode + System.identityHashCode(keyring);
    hashCode = 31 * hashCode + System.identityHashCode(cmm);
    hashCode = 31 * hashCode + Objects.hashCode(algorithmSuite);
    hashCode = 31 * hashCode + plaintextOverride.hashCode();
    hashCode = 31 * hashCode + Objects.hashCode(beaconConfig);
    return hashCode;
  }

  /** Names the keyring and CMM by their classes; prints the resolved logical table name. */
  @Override
  public String toString() {
    return ModelToString.of("DynamoDbTableEncryptionConfig")
        .add("tableName", tableName)
        .add("logicalTableName", logicalTableName())
        .add("schema", schema)
        .addComponent("keyring", keyring)
        .addComponent("cmm", cmm)
        .add("algorithmSuite", algorithmSuite)
        .add("plaintextOverride", plaintextOverride)
        .add("beaconConfig", beaconConfig)
        .build();
  }

  /** Builds a {@link DynamoDbTableEncryptionConfig}; the table name and schema are required. */
  public static final class Builder {

    private String tableName;
    private String logicalTableName;
    private ItemEncryptionSchema schema;
    private Keyring keyring;
    private CryptographicMaterialsManager cmm;
    private DbeAlgorithmSuite algorithmSuite;
    private PlaintextOverride plaintextOverride =
        PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ;
    private BeaconConfig beaconConfig;

    private Builder() {}

    /** The physical table name that requests name. Required. */
    public Builder tableName(String tableName) {
      this.tableName = tableName;
      return this;
    }

    /**
     * The name bound into each item; defaults to the table name. Set it to the original name to
     * keep reading items restored into a table with a different name.
     */
    public Builder logicalTableName(String logicalTableName) {
      this.logicalTableName = logicalTableName;
      return this;
    }

    /** Which attributes are encrypted, signed, or left alone, and the primary key. Required. */
    public Builder schema(ItemEncryptionSchema schema) {
      this.schema = schema;
      return this;
    }

    /** Set this or {@link #cmm}, not both. */
    public Builder keyring(Keyring keyring) {
      this.keyring = keyring;
      return this;
    }

    /** Set this or {@link #keyring}, not both. */
    public Builder cmm(CryptographicMaterialsManager cmm) {
      this.cmm = cmm;
      return this;
    }

    /** Optional; the materials manager's default suite is used when unset. */
    public Builder algorithmSuite(DbeAlgorithmSuite algorithmSuite) {
      this.algorithmSuite = algorithmSuite;
      return this;
    }

    /**
     * Allows plaintext writes or reads, for moving a table to or from encrypted items. Defaults to
     * {@link PlaintextOverride#FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ}.
     */
    public Builder plaintextOverride(PlaintextOverride plaintextOverride) {
      this.plaintextOverride = Objects.requireNonNull(plaintextOverride, "plaintextOverride");
      return this;
    }

    /**
     * Makes the table searchable. Each signed compound beacon is added to the schema as {@code
     * signOnly}, so leave it out of the schema.
     */
    public Builder beaconConfig(BeaconConfig beaconConfig) {
      this.beaconConfig = beaconConfig;
      return this;
    }

    /**
     * Builds the {@code DynamoDbTableEncryptionConfig}.
     *
     * @throws InvalidConfigurationException if the table name or schema is unset
     */
    public DynamoDbTableEncryptionConfig build() {
      return new DynamoDbTableEncryptionConfig(this);
    }
  }
}
