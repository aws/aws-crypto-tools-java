// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Supplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyMaterialsSource;
import software.amazon.cryptography.materialproviders.SecretBytes;
import software.amazon.cryptography.materialproviders.cache.CacheEntry;
import software.amazon.cryptography.materialproviders.cache.CacheKey;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;
import software.amazon.cryptography.materialproviders.cache.DefaultCache;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryRequest;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.keystore.BeaconKeyMaterials;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;

/**
 * Beacon keys read through the MPL key store and cache (SearchInfo.dfy {@code getKeysCache}). Every
 * MPL failure becomes the DB-ESDK exception of its kind, because a beacon key read has no
 * StructuredEncryption level in between. A key store or cache the caller implemented can throw
 * anything; what it throws is converted as a caller's component's failure ({@link
 * CallerComponents}).
 */
public final class MplBeaconKeyMaterials implements BeaconKeyMaterialsSource {

  private final KeyStore keyStore;
  private final CryptographicMaterialsCache cache;
  private final boolean callersKeyStore;
  // The resource of a cache the caller implemented, or null when the cache is one of the MPL's.
  private final CustomComponentResource callersCacheResource;

  private MplBeaconKeyMaterials(KeyStore keyStore, CryptographicMaterialsCache cache) {
    this.keyStore = keyStore;
    this.cache = cache;
    this.callersKeyStore = !CallerComponents.isMaterialProvidersClass(keyStore);
    this.callersCacheResource =
        CallerComponents.isMaterialProvidersClass(cache)
            ? null
            : CallerComponents.resourceOf(cache);
  }

  /**
   * Reads through {@code keyStore}, caching in {@code configuredCache}, or when it is null in a new
   * {@link DefaultCache} of {@code defaultEntryCapacity} entries.
   */
  public static MplBeaconKeyMaterials create(
      KeyStore keyStore, CryptographicMaterialsCache configuredCache, int defaultEntryCapacity) {
    CryptographicMaterialsCache cache =
        configuredCache != null
            ? configuredCache
            : converted(() -> DefaultCache.builder().entryCapacity(defaultEntryCapacity).build());
    return new MplBeaconKeyMaterials(keyStore, cache);
  }

  /** The key store's logical name, which beacon key cache identifiers include. */
  public static String logicalKeyStoreName(KeyStore keyStore) {
    if (CallerComponents.isMaterialProvidersClass(keyStore)) {
      return converted(() -> keyStore.getKeyStoreInfo().logicalKeyStoreName());
    }
    return CallerComponents.call(
        () -> keyStore.getKeyStoreInfo().logicalKeyStoreName(),
        CallerComponents.resourceOf(keyStore));
  }

  @Override
  public Optional<CachedKeys> cached(byte[] cacheIdentifier) {
    Optional<CacheEntry> entry =
        cacheCall(
            () ->
                cache
                    .getCacheEntry(
                        GetCacheEntryRequest.builder().key(CacheKey.of(cacheIdentifier)).build())
                    .entry());
    if (!entry.isPresent()) {
      return Optional.empty();
    }
    long creationTimeSeconds = entry.get().creationTime().getEpochSecond();
    // Another user of a shared cache can store branch key materials under any identifier; the
    // provider rejects such an entry only if it is fresh enough to be used.
    return Optional.of(
        entry
            .get()
            .beaconKeyMaterials()
            .map(
                materials ->
                    new CachedKeys(
                        materials.beaconKeyIdentifier(),
                        toArrays(materials.hmacKeys()),
                        creationTimeSeconds))
            .orElseGet(() -> new CachedKeys(null, Collections.emptyMap(), creationTimeSeconds)));
  }

  @Override
  public Map<String, byte[]> retrieve(
      String beaconKeyId,
      Function<byte[], Map<String, byte[]>> deriveHmacKeys,
      byte[] cacheIdentifier,
      long creationTimeSeconds,
      long expiryTimeSeconds) {
    // A failed read names the beacon key, as the MPL's key store does, unless the key store's
    // exception names a resource of its own.
    Supplier<BeaconKeyMaterials> read =
        () ->
            keyStore
                .getBeaconKey(GetBeaconKeyRequest.builder().branchKeyId(beaconKeyId).build())
                .beaconKeyMaterials();
    BeaconKeyMaterials materials =
        callersKeyStore
            ? CallerComponents.call(read, BranchKeyResource.of(beaconKeyId))
            : converted(read);
    SecretBytes beaconKey =
        materials
            .beaconKey()
            .orElseThrow(
                () ->
                    InvalidMaterialsException.builder()
                        .message("beacon key unexpectedly empty")
                        .build());
    byte[] keyBytes = beaconKey.toByteArray();
    Map<String, byte[]> hmacKeys;
    try {
      hmacKeys = deriveHmacKeys.apply(keyBytes);
    } finally {
      Arrays.fill(keyBytes, (byte) 0);
    }
    Map<String, SecretBytes> secrets = new LinkedHashMap<>();
    hmacKeys.forEach((name, key) -> secrets.put(name, SecretBytes.copyOf(key)));
    try {
      CacheEntry entry =
          CacheEntry.builder()
              .beaconKeyMaterials(materials.toHmacKeysOnly(secrets))
              .creationTime(Instant.ofEpochSecond(creationTimeSeconds))
              .expiryTime(Instant.ofEpochSecond(expiryTimeSeconds))
              .build();
      cacheCall(
          () ->
              cache.putCacheEntry(
                  PutCacheEntryRequest.builder()
                      .key(CacheKey.of(cacheIdentifier))
                      .entry(entry)
                      .build()));
    } catch (RuntimeException failure) {
      // The keys leave this method only on success; on failure no one else holds them.
      hmacKeys.values().forEach(key -> Arrays.fill(key, (byte) 0));
      throw failure;
    } finally {
      secrets.values().forEach(SecretBytes::destroy);
    }
    return hmacKeys;
  }

  private static Map<String, byte[]> toArrays(Map<String, SecretBytes> keys) {
    Map<String, byte[]> arrays = new LinkedHashMap<>();
    keys.forEach((name, key) -> arrays.put(name, key.toByteArray()));
    return arrays;
  }

  private <T> T cacheCall(Supplier<T> call) {
    return callersCacheResource != null
        ? CallerComponents.call(call, callersCacheResource)
        : converted(call);
  }

  private static <T> T converted(Supplier<T> mplCall) {
    try {
      return mplCall.get();
    } catch (MaterialProvidersException e) {
      throw MplFailures.fromMpl(e);
    }
  }
}
