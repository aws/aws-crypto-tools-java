// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * The key store and cache a {@link KeyStoreBeaconKeyProvider} reads beacon keys through, so this
 * package makes no MPL calls (they stay in {@code internal.mpl}). The provider decides the cache
 * identifier, whether an entry is fresh enough, and how HMAC keys are derived; this does the reads
 * and writes.
 */
public interface BeaconKeyMaterialsSource {
  /**
   * A cached entry: the beacon key ID it was stored for, its HMAC keys, and when it was stored. An
   * entry that holds no beacon key materials has a null ID and no HMAC keys.
   */
  static final class CachedKeys {
    private final String beaconKeyId;
    private final Map<String, byte[]> hmacKeys;
    private final long creationTimeSeconds;

    public CachedKeys(String beaconKeyId, Map<String, byte[]> hmacKeys, long creationTimeSeconds) {
      this.beaconKeyId = beaconKeyId;
      this.hmacKeys = hmacKeys;
      this.creationTimeSeconds = creationTimeSeconds;
    }

    public String beaconKeyId() {
      return beaconKeyId;
    }

    public Map<String, byte[]> hmacKeys() {
      return hmacKeys;
    }

    public long creationTimeSeconds() {
      return creationTimeSeconds;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof CachedKeys)) {
        return false;
      }
      CachedKeys that = (CachedKeys) other;
      return Objects.equals(beaconKeyId, that.beaconKeyId)
          && Objects.equals(hmacKeys, that.hmacKeys)
          && creationTimeSeconds == that.creationTimeSeconds;
    }

    @Override
    public int hashCode() {
      return Objects.hash(beaconKeyId, hmacKeys, creationTimeSeconds);
    }

    @Override
    public String toString() {
      return "CachedKeys[beaconKeyId="
          + beaconKeyId
          + ", hmacKeys="
          + hmacKeys
          + ", creationTimeSeconds="
          + creationTimeSeconds
          + "]";
    }
  }

  /** The entry under {@code cacheIdentifier}; empty on a miss. */
  Optional<CachedKeys> cached(byte[] cacheIdentifier);

  /**
   * Reads {@code beaconKeyId}'s beacon key from the key store, derives its HMAC keys with {@code
   * deriveHmacKeys}, caches them (not the beacon key) under {@code cacheIdentifier}, and returns
   * them.
   */
  Map<String, byte[]> retrieve(
      String beaconKeyId,
      Function<byte[], Map<String, byte[]>> deriveHmacKeys,
      byte[] cacheIdentifier,
      long creationTimeSeconds,
      long expiryTimeSeconds);
}
