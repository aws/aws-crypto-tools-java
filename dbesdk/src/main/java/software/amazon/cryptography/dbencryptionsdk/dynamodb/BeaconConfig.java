// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;

/**
 * A table's searchable encryption: its beacons, the virtual fields and shared parts they use, and
 * where the beacon key comes from. Set it with {@link
 * DynamoDbTableEncryptionConfig.Builder#beaconConfig}.
 *
 * <p>The checks that need the table's {@link ItemEncryptionSchema}, such as that a standard beacon
 * covers an encrypted attribute, run when an interceptor or transforms client is built from the
 * table configuration.
 */
public final class BeaconConfig {

  // ConvertVersionWithSource rejects a maximum of 255 or more; Dafny reads 0 as unset, but the
  // Dafny-era Java builder rejects it before Dafny runs.
  private static final int LARGEST_MAXIMUM_NUMBER_OF_PARTITIONS = 254;

  private final List<StandardBeacon> standardBeacons;
  private final List<CompoundBeacon> compoundBeacons;
  private final List<VirtualField> virtualFields;
  private final List<EncryptedPart> encryptedParts;
  private final List<SignedPart> signedParts;
  private final KeyStore keyStore;
  private final BeaconKeySource keySource;
  // Null when unset: the maximum is then 1, and the default is the maximum.
  private final Integer maximumNumberOfPartitions;
  private final Integer defaultNumberOfPartitions;
  private final PartitionSelector partitionSelector;

  private BeaconConfig(Builder builder) {
    this.standardBeacons = builder.standardBeacons;
    this.compoundBeacons = Required.optionalList(builder.compoundBeacons, "compoundBeacons");
    this.virtualFields = Required.optionalList(builder.virtualFields, "virtualFields");
    this.encryptedParts = Required.optionalList(builder.encryptedParts, "encryptedParts");
    this.signedParts = Required.optionalList(builder.signedParts, "signedParts");
    this.keyStore = builder.keyStore;
    this.keySource = builder.keySource;
    this.maximumNumberOfPartitions = builder.maximumNumberOfPartitions;
    this.defaultNumberOfPartitions = builder.defaultNumberOfPartitions;
    this.partitionSelector = builder.partitionSelector;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this configuration's values; a list that was never set stays unset. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.standardBeacons = standardBeacons;
    builder.compoundBeacons = compoundBeacons.isEmpty() ? null : compoundBeacons;
    builder.virtualFields = virtualFields.isEmpty() ? null : virtualFields;
    builder.encryptedParts = encryptedParts.isEmpty() ? null : encryptedParts;
    builder.signedParts = signedParts.isEmpty() ? null : signedParts;
    builder.keyStore = keyStore;
    builder.keySource = keySource;
    builder.maximumNumberOfPartitions = maximumNumberOfPartitions;
    builder.defaultNumberOfPartitions = defaultNumberOfPartitions;
    builder.partitionSelector = partitionSelector;
    return builder;
  }

  /** Unmodifiable. */
  public List<StandardBeacon> standardBeacons() {
    return standardBeacons;
  }

  /** Unmodifiable. */
  public List<CompoundBeacon> compoundBeacons() {
    return compoundBeacons;
  }

  /** Unmodifiable. */
  public List<VirtualField> virtualFields() {
    return virtualFields;
  }

  /** The encrypted parts any compound beacon's constructors may name. Unmodifiable. */
  public List<EncryptedPart> encryptedParts() {
    return encryptedParts;
  }

  /** The signed parts any compound beacon's constructors may name. Unmodifiable. */
  public List<SignedPart> signedParts() {
    return signedParts;
  }

  /** The key store that holds the beacon keys. */
  public KeyStore keyStore() {
    return keyStore;
  }

  public BeaconKeySource keySource() {
    return keySource;
  }

  /** How many partitions each item's beacons can be written to: the value set, else 1. */
  public int maximumNumberOfPartitions() {
    return maximumNumberOfPartitions == null ? 1 : maximumNumberOfPartitions;
  }

  /**
   * How many partitions a beacon that doesn't set {@link StandardBeacon.Builder#numberOfPartitions}
   * is split across: the value set, else {@link #maximumNumberOfPartitions()}.
   */
  public int defaultNumberOfPartitions() {
    return defaultNumberOfPartitions == null
        ? maximumNumberOfPartitions()
        : defaultNumberOfPartitions;
  }

  /**
   * The selector set on the builder; empty when the default is used, which puts each item in a
   * random partition. No selector is called when the maximum number of partitions is 1.
   */
  public Optional<PartitionSelector> partitionSelector() {
    return Optional.ofNullable(partitionSelector);
  }

  /**
   * Equal when the lists, in order, the key sources and the {@linkplain
   * #maximumNumberOfPartitions() partition counts} are equal, and the key store and partition
   * selector are the same objects: neither has value equality of its own, so they compare by
   * identity. The counts are compared as resolved, so an unset maximum equals a maximum of 1.
   */
  // The key store and partition selector compare by identity on purpose, as documented above.
  @SuppressWarnings("ReferenceEquality")
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof BeaconConfig)) {
      return false;
    }
    BeaconConfig other = (BeaconConfig) o;
    return (standardBeacons.equals(other.standardBeacons)
        && compoundBeacons.equals(other.compoundBeacons)
        && virtualFields.equals(other.virtualFields)
        && encryptedParts.equals(other.encryptedParts)
        && signedParts.equals(other.signedParts)
        && keyStore == other.keyStore
        && keySource.equals(other.keySource)
        && maximumNumberOfPartitions() == other.maximumNumberOfPartitions()
        && defaultNumberOfPartitions() == other.defaultNumberOfPartitions()
        && partitionSelector == other.partitionSelector);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + standardBeacons.hashCode();
    hashCode = 31 * hashCode + compoundBeacons.hashCode();
    hashCode = 31 * hashCode + virtualFields.hashCode();
    hashCode = 31 * hashCode + encryptedParts.hashCode();
    hashCode = 31 * hashCode + signedParts.hashCode();
    hashCode = 31 * hashCode + System.identityHashCode(keyStore);
    hashCode = 31 * hashCode + keySource.hashCode();
    hashCode = 31 * hashCode + maximumNumberOfPartitions();
    hashCode = 31 * hashCode + defaultNumberOfPartitions();
    hashCode = 31 * hashCode + System.identityHashCode(partitionSelector);
    return hashCode;
  }

  /**
   * Names the key store and partition selector by their classes, prints the partition counts as
   * resolved, as {@link #equals} compares them, and leaves out the lists that were never set.
   */
  @Override
  public String toString() {
    return ModelToString.of("BeaconConfig")
        .add("standardBeacons", standardBeacons)
        .add("compoundBeacons", compoundBeacons.isEmpty() ? null : compoundBeacons)
        .add("virtualFields", virtualFields.isEmpty() ? null : virtualFields)
        .add("encryptedParts", encryptedParts.isEmpty() ? null : encryptedParts)
        .add("signedParts", signedParts.isEmpty() ? null : signedParts)
        .addComponent("keyStore", keyStore)
        .add("keySource", keySource)
        .add("maximumNumberOfPartitions", maximumNumberOfPartitions())
        .add("defaultNumberOfPartitions", defaultNumberOfPartitions())
        .addComponent("partitionSelector", partitionSelector)
        .build();
  }

  /**
   * Builds a {@link BeaconConfig}; a standard beacon, the key store and the key source are
   * required.
   */
  public static final class Builder {

    private List<StandardBeacon> standardBeacons;
    private List<CompoundBeacon> compoundBeacons;
    private List<VirtualField> virtualFields;
    private List<EncryptedPart> encryptedParts;
    private List<SignedPart> signedParts;
    private KeyStore keyStore;
    private BeaconKeySource keySource;
    private Integer maximumNumberOfPartitions;
    private Integer defaultNumberOfPartitions;
    private PartitionSelector partitionSelector;

    private Builder() {}

    /** Required: at least one. */
    public Builder standardBeacons(StandardBeacon... standardBeacons) {
      return standardBeacons(Arrays.asList(standardBeacons));
    }

    public Builder standardBeacons(Collection<StandardBeacon> standardBeacons) {
      this.standardBeacons = ImmutableCopies.list(standardBeacons);
      return this;
    }

    public Builder compoundBeacons(CompoundBeacon... compoundBeacons) {
      return compoundBeacons(Arrays.asList(compoundBeacons));
    }

    public Builder compoundBeacons(Collection<CompoundBeacon> compoundBeacons) {
      this.compoundBeacons = ImmutableCopies.list(compoundBeacons);
      return this;
    }

    public Builder virtualFields(VirtualField... virtualFields) {
      return virtualFields(Arrays.asList(virtualFields));
    }

    public Builder virtualFields(Collection<VirtualField> virtualFields) {
      this.virtualFields = ImmutableCopies.list(virtualFields);
      return this;
    }

    /** Encrypted parts that any compound beacon's constructors may name. */
    public Builder encryptedParts(EncryptedPart... encryptedParts) {
      return encryptedParts(Arrays.asList(encryptedParts));
    }

    public Builder encryptedParts(Collection<EncryptedPart> encryptedParts) {
      this.encryptedParts = ImmutableCopies.list(encryptedParts);
      return this;
    }

    /** Signed parts that any compound beacon's constructors may name. */
    public Builder signedParts(SignedPart... signedParts) {
      return signedParts(Arrays.asList(signedParts));
    }

    public Builder signedParts(Collection<SignedPart> signedParts) {
      this.signedParts = ImmutableCopies.list(signedParts);
      return this;
    }

    /** Required: the key store that holds the beacon keys. */
    public Builder keyStore(KeyStore keyStore) {
      this.keyStore = keyStore;
      return this;
    }

    /** Required: which beacon key to use. */
    public Builder keySource(BeaconKeySource keySource) {
      this.keySource = keySource;
      return this;
    }

    /**
     * How many partitions each item's beacons can be written to, 1 to 254; defaults to 1. More
     * partitions spread the items that share a beacon value across more beacon values, and a query
     * on a beacon split across several partitions has to be sent once for each of them. Null unsets
     * it.
     */
    public Builder maximumNumberOfPartitions(Integer maximumNumberOfPartitions) {
      this.maximumNumberOfPartitions = maximumNumberOfPartitions;
      return this;
    }

    /**
     * How many partitions a beacon that doesn't set {@link
     * StandardBeacon.Builder#numberOfPartitions} is split across: at least 1 and less than {@link
     * #maximumNumberOfPartitions}. Defaults to the maximum; null unsets it.
     */
    public Builder defaultNumberOfPartitions(Integer defaultNumberOfPartitions) {
      this.defaultNumberOfPartitions = defaultNumberOfPartitions;
      return this;
    }

    /** Chooses each written item's partition; defaults to a random partition. */
    public Builder partitionSelector(PartitionSelector partitionSelector) {
      this.partitionSelector = partitionSelector;
      return this;
    }

    /**
     * Builds the {@code BeaconConfig}.
     *
     * @throws InvalidConfigurationException if there is no standard beacon; the maximum number of
     *     partitions is outside 1 to 254; the default number of partitions is less than 1 or not
     *     less than the maximum (which is 1 when unset); the key store or key source is unset;
     *     another list was set empty; a beacon or part passed to a style, an encrypted part or a
     *     constructor differs from the one listed here under its name; a field passed to {@link
     *     StandardBeacon.Builder#virtualField} is not listed in {@link #virtualFields} or differs
     *     from the one listed there under its name; or a beacon is shared with itself or with a
     *     beacon that is itself shared
     */
    public BeaconConfig build() {
      Required.nonEmpty(standardBeacons, "standardBeacons");
      Required.value(keyStore, "keyStore");
      Required.value(keySource, "keySource");
      checkPartitionCounts();
      BeaconConfig config = new BeaconConfig(this);
      BeaconReferences.check(config);
      return config;
    }

    // ConvertVersionWithSource checks these before any beacon.
    private void checkPartitionCounts() {
      int maximum = maximumNumberOfPartitions == null ? 1 : maximumNumberOfPartitions;
      if (maximum < 1 || maximum > LARGEST_MAXIMUM_NUMBER_OF_PARTITIONS) {
        throw invalid(
            "Invalid maximumNumberOfPartitions specified, "
                + maximum
                + ", must be 0 < maximumNumberOfPartitions < 255.");
      }
      if (defaultNumberOfPartitions != null
          && (defaultNumberOfPartitions < 1 || defaultNumberOfPartitions >= maximum)) {
        throw invalid(
            "Invalid defaultNumberOfPartitions specified, "
                + defaultNumberOfPartitions
                + ", must be 0 < defaultNumberOfPartitions < maximumNumberOfPartitions.");
      }
    }

    private static InvalidConfigurationException invalid(String message) {
      return InvalidConfigurationException.builder().message(message).build();
    }
  }
}
