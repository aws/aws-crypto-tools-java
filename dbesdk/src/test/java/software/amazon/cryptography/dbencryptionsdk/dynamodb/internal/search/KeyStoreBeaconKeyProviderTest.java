// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestStrings;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;

class KeyStoreBeaconKeyProviderTest {

  private static final List<String> BEACON_NAMES = Arrays.asList("b1", "b2");
  private static final byte[] RAW_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
  private static final byte[] PARTITION = "part".getBytes(StandardCharsets.UTF_8);
  private static final byte[] LOGICAL = "logical".getBytes(StandardCharsets.UTF_8);
  private static final long TTL_SECONDS = 100;

  @Test
  void literalReturnsConfiguredKeysAndRejectsAKeyId() {
    LiteralBeaconKeyProvider source =
        new LiteralBeaconKeyProvider(Collections.singletonMap("b1", RAW_KEY));

    assertInstanceOf(MaybeKeyMap.Keys.class, source.getKeyMap(new MaybeKeyId.DontUse()));
    assertThrows(InternalException.class, () -> source.getKeyMap(new MaybeKeyId.Explicit("x")));
  }

  @Test
  void singleTenantDerivesKeysThenServesFromCacheWithinTtl() {
    FakeMaterials retriever = new FakeMaterials(RAW_KEY);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(retriever, new MutableClock(1000)));

    MaybeKeyMap first = source.getKeyMap(new MaybeKeyId.DontUse());
    source.getKeyMap(new MaybeKeyId.DontUse());

    Map<String, byte[]> keys = assertInstanceOf(MaybeKeyMap.Keys.class, first).keys();
    assertArrayEquals(BeaconKeyDerivation.deriveBeaconKey(RAW_KEY, "b1"), keys.get("b1"));
    assertArrayEquals(BeaconKeyDerivation.deriveBeaconKey(RAW_KEY, "b2"), keys.get("b2"));
    assertEquals(1, retriever.calls, "second lookup within TTL must hit the cache");
  }

  @Test
  void singleTenantRejectsASuppliedKeyId() {
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(new FakeMaterials(RAW_KEY), new MutableClock(1000)));

    assertThrows(InternalException.class, () -> source.getKeyMap(new MaybeKeyId.Explicit("x")));
  }

  // A lone surrogate has no UTF-8 form; Dafny's encode fails before the cache or the key store is
  // read (SearchInfo.dfy getKeysCache).
  @Test
  void aConfiguredKeyIdThatIsNotUnicodeIsInvalidConfiguration() {
    FakeMaterials materials = new FakeMaterials(RAW_KEY);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key\uD800"),
            BEACON_NAMES,
            context(materials, new MutableClock(1000)));

    InvalidConfigurationException thrown =
        assertThrowsExactly(
            InvalidConfigurationException.class, () -> source.getKeyMap(new MaybeKeyId.DontUse()));
    assertEquals("The beacon key ID is not valid UTF-8.", thrown.getMessage());
    assertNull(materials.lastIdentifier);
    assertEquals(0, materials.calls);
  }

  // A surrogate pair is one code point with a four-byte UTF-8 form, so the key ID is valid.
  @Test
  void aKeyIdWithASurrogatePairIsAccepted() {
    FakeMaterials materials = new FakeMaterials(RAW_KEY);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key\uD83D\uDE00"),
            BEACON_NAMES,
            context(materials, new MutableClock(1000)));

    assertInstanceOf(MaybeKeyMap.Keys.class, source.getKeyMap(new MaybeKeyId.DontUse()));
    assertEquals(1, materials.calls);
  }

  @Test
  void aRequestedKeyIdThatIsNotUnicodeIsAnUnsupportedRequest() {
    FakeMaterials materials = new FakeMaterials(RAW_KEY);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Multi(),
            BEACON_NAMES,
            context(materials, new MutableClock(1000)));

    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> source.getKeyMap(new MaybeKeyId.Explicit("tenant\uD800")));
    assertEquals("A beacon key ID in the request is not valid UTF-8.", thrown.getMessage());
    assertNull(materials.lastIdentifier);
    assertEquals(0, materials.calls);
  }

  @Test
  void multiTenantDispatchesOnTheKeyIdTriState() {
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Multi(),
            BEACON_NAMES,
            context(new FakeMaterials(RAW_KEY), new MutableClock(1000)));

    assertThrows(InternalException.class, () -> source.getKeyMap(new MaybeKeyId.DontUse()));
    assertInstanceOf(
        MaybeKeyMap.ShouldHaveKeys.class, source.getKeyMap(new MaybeKeyId.ShouldHave()));
    assertInstanceOf(MaybeKeyMap.Keys.class, source.getKeyMap(new MaybeKeyId.Explicit("tenant1")));
  }

  @Test
  void expiredCacheEntryIsRefetched() {
    FakeMaterials retriever = new FakeMaterials(RAW_KEY);
    MutableClock clock = new MutableClock(1000);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(retriever, clock));

    source.getKeyMap(new MaybeKeyId.DontUse());
    clock.advanceSeconds(TTL_SECONDS + 1);
    source.getKeyMap(new MaybeKeyId.DontUse());

    assertEquals(2, retriever.calls, "lookup past the TTL must retrieve again");
  }

  @Test
  void anEntryExactlyTtlOldIsStillUsed() {
    FakeMaterials retriever = new FakeMaterials(RAW_KEY);
    MutableClock clock = new MutableClock(1000);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(retriever, clock));

    source.getKeyMap(new MaybeKeyId.DontUse());
    clock.advanceSeconds(TTL_SECONDS);
    source.getKeyMap(new MaybeKeyId.DontUse());

    assertEquals(1, retriever.calls, "an entry exactly TTL old is within the TTL");
  }

  @Test
  void cacheIdentifierMatchesTheDafnyByteLayout() {
    FakeMaterials cache = new FakeMaterials(RAW_KEY);
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(cache, new MutableClock(1000)));

    source.getKeyMap(new MaybeKeyId.DontUse());

    assertArrayEquals(expectedCacheIdentifier("key1"), cache.lastIdentifier);
  }

  @Test
  void aFreshEntryForAnotherBeaconKeyIsRejected() {
    FakeMaterials cache = new FakeMaterials(RAW_KEY);
    cache.store.put(
        TestStrings.hex(expectedCacheIdentifier("key1")),
        new BeaconKeyMaterialsSource.CachedKeys(
            "other", Collections.singletonMap("b1", RAW_KEY), 1000));
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(cache, new MutableClock(1000)));

    InvalidMaterialsException e =
        assertThrows(
            InvalidMaterialsException.class, () -> source.getKeyMap(new MaybeKeyId.DontUse()));
    assertEquals("Invalid Material Type.", e.getMessage());
  }

  @Test
  void anExpiredEntryOfAnotherTypeIsReplaced() {
    FakeMaterials cache = new FakeMaterials(RAW_KEY);
    cache.store.put(
        TestStrings.hex(expectedCacheIdentifier("key1")),
        new BeaconKeyMaterialsSource.CachedKeys(
            null, Collections.emptyMap(), 1000 - TTL_SECONDS - 1));
    KeyStoreBeaconKeyProvider source =
        new KeyStoreBeaconKeyProvider(
            new KeyStoreBeaconKeyProvider.KeyLocation.Single("key1"),
            BEACON_NAMES,
            context(cache, new MutableClock(1000)));

    source.getKeyMap(new MaybeKeyId.DontUse());

    assertEquals(1, cache.calls);
  }

  private static KeyStoreBeaconKeyProvider.Context context(
      BeaconKeyMaterialsSource materials, Clock clock) {
    return new KeyStoreBeaconKeyProvider.Context(materials, TTL_SECONDS, PARTITION, LOGICAL, clock);
  }

  // Independent oracle for the cache identifier: SHA-384 of 0x02 0x00 0x03 0x00 · partition
  // · 0x00 · logicalKeyStoreName · 0x00 · utf8(keyId).
  private static byte[] expectedCacheIdentifier(String keyId) {
    try {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.write(new byte[] {0x02, 0x00, 0x03, 0x00});
      out.write(PARTITION);
      out.write(0x00);
      out.write(LOGICAL);
      out.write(0x00);
      out.write(keyId.getBytes(StandardCharsets.UTF_8));
      return MessageDigest.getInstance("SHA-384").digest(out.toByteArray());
    } catch (Exception e) {
      throw new AssertionError(e);
    }
  }

  // A key store that always returns RAW_KEY, counting reads, over an in-memory cache.
  private static final class FakeMaterials implements BeaconKeyMaterialsSource {

    private final byte[] key;
    private final Map<String, CachedKeys> store = new HashMap<>();
    private int calls;
    private byte[] lastIdentifier;

    FakeMaterials(byte[] key) {
      this.key = key;
    }

    @Override
    public Optional<CachedKeys> cached(byte[] cacheIdentifier) {
      lastIdentifier = cacheIdentifier;
      return Optional.ofNullable(store.get(TestStrings.hex(cacheIdentifier)));
    }

    @Override
    public Map<String, byte[]> retrieve(
        String beaconKeyId,
        Function<byte[], Map<String, byte[]>> deriveHmacKeys,
        byte[] cacheIdentifier,
        long creationTimeSeconds,
        long expiryTimeSeconds) {
      calls++;
      Map<String, byte[]> keys = deriveHmacKeys.apply(key);
      store.put(
          TestStrings.hex(cacheIdentifier), new CachedKeys(beaconKeyId, keys, creationTimeSeconds));
      return keys;
    }
  }

  private static final class MutableClock extends Clock {

    private long epochSeconds;

    MutableClock(long epochSeconds) {
      this.epochSeconds = epochSeconds;
    }

    void advanceSeconds(long seconds) {
      epochSeconds += seconds;
    }

    @Override
    public Instant instant() {
      return Instant.ofEpochSecond(epochSeconds);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }
}
