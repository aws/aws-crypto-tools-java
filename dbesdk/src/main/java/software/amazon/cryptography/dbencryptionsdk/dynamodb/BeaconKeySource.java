// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;

/**
 * Which beacon key computes a table's beacons, and how long it is cached. Every branch key in a key
 * store has a beacon key with the same ID.
 */
public final class BeaconKeySource {

  private final String beaconKeyId;
  private final Duration cacheTtl;
  private final CryptographicMaterialsCache cache;
  private final String partitionId;

  private BeaconKeySource(Builder builder) {
    this.beaconKeyId = builder.beaconKeyId;
    this.cacheTtl = builder.cacheTtl;
    this.cache = builder.cache;
    this.partitionId = builder.partitionId;
  }

  /** One beacon key, {@code beaconKeyId}, for every item. */
  public static Builder singleBeaconKey(String beaconKeyId) {
    return new Builder(Required.value(beaconKeyId, "beaconKeyId"));
  }

  /** A builder holding this key source's values. */
  public Builder toBuilder() {
    Builder builder = new Builder(beaconKeyId);
    builder.cacheTtl = cacheTtl;
    builder.cache = cache;
    builder.partitionId = partitionId;
    return builder;
  }

  /** The beacon key's ID. */
  public String beaconKeyId() {
    return beaconKeyId;
  }

  /** How long a beacon key is used from the cache before it is read from the key store again. */
  public Duration cacheTtl() {
    return cacheTtl;
  }

  /** The cache set on the builder; empty when the table uses its own one-entry cache. */
  public Optional<CryptographicMaterialsCache> cache() {
    return Optional.ofNullable(cache);
  }

  /** The partition ID set on the builder; empty when a random one is used. */
  public Optional<String> partitionId() {
    return Optional.ofNullable(partitionId);
  }

  /**
   * Equal when the beacon key IDs, cache TTLs and partition IDs are equal and the cache is the same
   * object, or both are unset: a cache has no value equality of its own, so it compares by
   * identity.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof BeaconKeySource other)) {
      return false;
    }
    return (
      beaconKeyId.equals(other.beaconKeyId) &&
      cacheTtl.equals(other.cacheTtl) &&
      cache == other.cache &&
      Objects.equals(partitionId, other.partitionId)
    );
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + beaconKeyId.hashCode();
    hashCode = 31 * hashCode + cacheTtl.hashCode();
    hashCode = 31 * hashCode + System.identityHashCode(cache);
    hashCode = 31 * hashCode + Objects.hashCode(partitionId);
    return hashCode;
  }

  /** Names the cache by its class. */
  @Override
  public String toString() {
    return ModelToString
      .of("BeaconKeySource")
      .add("beaconKeyId", beaconKeyId)
      .add("cacheTtl", cacheTtl)
      .addComponent("cache", cache)
      .add("partitionId", partitionId)
      .build();
  }

  /** Builds a {@link BeaconKeySource}; the cache TTL is required. */
  public static final class Builder {

    private final String beaconKeyId;
    private Duration cacheTtl;
    private CryptographicMaterialsCache cache;
    private String partitionId;

    private Builder(String beaconKeyId) {
      this.beaconKeyId = beaconKeyId;
    }

    /**
     * Required: how long a beacon key is used from the cache before it is read from the key store
     * again. Whole seconds, at least one.
     */
    public Builder cacheTtl(Duration cacheTtl) {
      this.cacheTtl = cacheTtl;
      return this;
    }

    /**
     * The cache to keep beacon keys in, such as one shared with other tables or with a
     * hierarchical keyring. When unset, the table gets its own cache of one entry.
     */
    public Builder cache(CryptographicMaterialsCache cache) {
      this.cache = cache;
      return this;
    }

    /**
     * Users of one cache share its entries only when their partition IDs, and their key stores'
     * logical names, are equal. When unset, a random ID is used, so nothing is shared.
     */
    public Builder partitionId(String partitionId) {
      this.partitionId = partitionId;
      return this;
    }

    /**
     * @throws InvalidConfigurationException if the cache TTL is unset, not whole seconds, shorter
     *     than one second, or longer than {@link Integer#MAX_VALUE} seconds
     */
    public BeaconKeySource build() {
      Required.value(cacheTtl, "cacheTtl");
      if (cacheTtl.getNano() != 0 || cacheTtl.getSeconds() < 1 || cacheTtl.getSeconds() > Integer.MAX_VALUE) {
        throw InvalidConfigurationException
          .builder()
          .message(
            "Beacon cacheTtl is " + cacheTtl + "; it must be whole seconds, from 1 to " + Integer.MAX_VALUE + "."
          )
          .build();
      }
      return new BeaconKeySource(this);
    }
  }
}
