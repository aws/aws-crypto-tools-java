// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A beacon key source that retrieves a branch key from a key store, derives the per-beacon HMAC
 * keys, and caches the result (Dafny {@code KeySource} over {@code SingleLoc}/ {@code MultiLoc},
 * {@code getKeysCache}/{@code getKeyMaterials}).
 *
 * <p>The key store and cache are reached through {@link BeaconKeyMaterialsSource}; the cache
 * identifier bytes, the per-source TTL check, and the HKDF derivation are computed here.
 */
public final class KeyStoreBeaconKeyProvider extends BeaconKeyProvider {

  /** Where the branch-key id comes from: a fixed id (single-tenant) or the query (multi-tenant). */
  public abstract static class KeyLocation {
    // Package-private: the subtypes in this package are the only ones.
    KeyLocation() {}

    /** Single-tenant: a fixed branch-key id; a query must not supply its own. */
    public static final class Single extends KeyLocation {
      private final String keyId;

      public Single(String keyId) {
        this.keyId = keyId;
      }

      public String keyId() {
        return keyId;
      }
    }

    /** Multi-tenant: the branch-key id is taken from the query/item. */
    public static final class Multi extends KeyLocation {

      public Multi() {}
    }
  }

  /**
   * What every lookup shares: the key store and cache, the TTL, and the cache identifier inputs.
   */
  public static final class Context {
    private final BeaconKeyMaterialsSource materials;
    private final long cacheTtlSeconds;
    private final byte[] partitionIdBytes;
    private final byte[] logicalKeyStoreNameBytes;
    private final Clock clock;

    public Context(
        BeaconKeyMaterialsSource materials,
        long cacheTtlSeconds,
        byte[] partitionIdBytes,
        byte[] logicalKeyStoreNameBytes,
        Clock clock) {
      this.materials = materials;
      this.cacheTtlSeconds = cacheTtlSeconds;
      this.partitionIdBytes = partitionIdBytes;
      this.logicalKeyStoreNameBytes = logicalKeyStoreNameBytes;
      this.clock = clock;
    }

    public BeaconKeyMaterialsSource materials() {
      return materials;
    }

    public long cacheTtlSeconds() {
      return cacheTtlSeconds;
    }

    public byte[] partitionIdBytes() {
      return partitionIdBytes;
    }

    public byte[] logicalKeyStoreNameBytes() {
      return logicalKeyStoreNameBytes;
    }

    public Clock clock() {
      return clock;
    }
  }

  // Cache-identifier framing bytes (MPL CacheConstants.dfy).
  private static final byte RESOURCE_ID_HIERARCHICAL_KEYRING = 0x02;
  private static final byte SCOPE_ID_SEARCHABLE_ENCRYPTION = 0x03;
  private static final byte NULL_BYTE = 0x00;

  private final KeyLocation location;
  private final List<String> beaconNames;
  private final Context context;

  public KeyStoreBeaconKeyProvider(
      KeyLocation location, List<String> beaconNames, Context context) {
    this.location = Objects.requireNonNull(location, "location");
    this.beaconNames = ImmutableCopies.list(beaconNames);
    this.context = context;
  }

  @Override
  public MaybeKeyMap getKeyMap(MaybeKeyId keyId) {
    if (location instanceof KeyLocation.Single) {
      if (!(keyId instanceof MaybeKeyId.DontUse)) {
        throw InternalException.builder()
            .message("Key ID should not be supplied with a single-tenant key store.")
            .build();
      }
      String configuredKeyId = ((KeyLocation.Single) location).keyId();
      if (!StandardCharsets.UTF_8.newEncoder().canEncode(configuredKeyId)) {
        throw InvalidConfigurationException.builder()
            .message("The beacon key ID is not valid UTF-8.")
            .build();
      }
      return new MaybeKeyMap.Keys(keysFor(configuredKeyId));
    }
    // KeyLocation's package-private constructor leaves Single and Multi as its only subclasses,
    // so the location is Multi here.
    if (keyId instanceof MaybeKeyId.DontUse) {
      throw InternalException.builder()
          .message("A key ID is required for a multi-tenant key store.")
          .build();
    }
    if (keyId instanceof MaybeKeyId.ShouldHave) {
      return new MaybeKeyMap.ShouldHaveKeys();
    }
    String requestedKeyId = ((MaybeKeyId.Explicit) keyId).id();
    // A tenant named in a query; a write's ID comes from a strict UTF-8 decode and always encodes.
    if (!StandardCharsets.UTF_8.newEncoder().canEncode(requestedKeyId)) {
      throw UnsupportedRequestException.builder()
          .message("A beacon key ID in the request is not valid UTF-8.")
          .build();
    }
    return new MaybeKeyMap.Keys(keysFor(requestedKeyId));
  }

  // Cached-or-retrieved HMAC keys for one beacon key id. A shared cache may hold an entry another
  // source stored with a longer TTL, so a hit is used only while within this source's TTL;
  // otherwise the key is retrieved, derived, and cached again (SearchInfo.dfy getKeysCache).
  private Map<String, byte[]> keysFor(String keyId) {
    byte[] cacheId = cacheIdentifier(keyId);
    long now = context.clock().instant().getEpochSecond();
    Optional<BeaconKeyMaterialsSource.CachedKeys> cached = context.materials().cached(cacheId);
    if (cached.isPresent()
        && now - cached.get().creationTimeSeconds() <= context.cacheTtlSeconds()) {
      if (cached.get().hmacKeys().isEmpty() || !keyId.equals(cached.get().beaconKeyId())) {
        throw InvalidMaterialsException.builder().message("Invalid Material Type.").build();
      }
      return cached.get().hmacKeys();
    }
    return context
        .materials()
        .retrieve(
            keyId,
            beaconKey -> BeaconKeyDerivation.deriveHmacKeys(beaconKey, beaconNames),
            cacheId,
            now,
            now + context.cacheTtlSeconds());
  }

  // SHA-384 of resourceId · NULL · scopeId · NULL · partitionId · NULL · logicalKeyStoreName
  // · NULL · utf8(keyId) (Dafny getKeyMaterials cache identifier).
  private byte[] cacheIdentifier(String keyId) {
    ByteArrayOutputStream identifier = new ByteArrayOutputStream();
    identifier.write(RESOURCE_ID_HIERARCHICAL_KEYRING);
    identifier.write(NULL_BYTE);
    identifier.write(SCOPE_ID_SEARCHABLE_ENCRYPTION);
    identifier.write(NULL_BYTE);
    writeAll(identifier, context.partitionIdBytes());
    identifier.write(NULL_BYTE);
    writeAll(identifier, context.logicalKeyStoreNameBytes());
    identifier.write(NULL_BYTE);
    writeAll(identifier, keyId.getBytes(StandardCharsets.UTF_8));
    return sha384(identifier.toByteArray());
  }

  private static void writeAll(ByteArrayOutputStream out, byte[] bytes) {
    out.write(bytes, 0, bytes.length);
  }

  private static byte[] sha384(byte[] input) {
    try {
      return MessageDigest.getInstance("SHA-384").digest(input);
    } catch (NoSuchAlgorithmException e) {
      throw SecurityProviderException.builder().message(e.getMessage()).cause(e).build();
    }
  }
}
