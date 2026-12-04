// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * The key store and cache a {@link KeyStoreBeaconKeyProvider} reads beacon keys through, so this
 * package makes no MPL calls (they stay in {@code internal.mpl}). The provider decides the cache
 * identifier, whether an entry is fresh enough, and how HMAC keys are derived; this does the
 * reads and writes.
 */
public interface BeaconKeyMaterialsSource {
  /**
   * A cached entry: the beacon key ID it was stored for, its HMAC keys, and when it was stored. An
   * entry that holds no beacon key materials has a null ID and no HMAC keys.
   */
  record CachedKeys(String beaconKeyId, Map<String, byte[]> hmacKeys, long creationTimeSeconds) {}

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
    long expiryTimeSeconds
  );
}
