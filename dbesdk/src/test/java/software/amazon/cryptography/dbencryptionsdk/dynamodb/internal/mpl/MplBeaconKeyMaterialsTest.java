// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryResponse;

class MplBeaconKeyMaterialsTest {

  // The derived keys are handed back only on success; when the cache put fails nobody else holds
  // them to clear.
  @Test
  void derivedKeysAreClearedWhenTheCachePutFails() {
    IllegalStateException failure = new IllegalStateException("cache full");
    CryptographicMaterialsCache cache =
        new CryptographicMaterialsCache() {
          @Override
          public GetCacheEntryResponse getCacheEntry(GetCacheEntryRequest request) {
            return GetCacheEntryResponse.builder().build();
          }

          @Override
          public PutCacheEntryResponse putCacheEntry(PutCacheEntryRequest request) {
            throw failure;
          }

          @Override
          public DeleteCacheEntryResponse deleteCacheEntry(DeleteCacheEntryRequest request) {
            throw new UnsupportedOperationException();
          }
        };
    byte[] derived = new byte[32];
    Arrays.fill(derived, (byte) 7);
    MplBeaconKeyMaterials materials =
        MplBeaconKeyMaterials.create(TestKeyStore.returning(new byte[32]), cache, 1);

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () ->
                materials.retrieve(
                    "beacon-key",
                    key -> Collections.singletonMap("secret", derived),
                    new byte[48],
                    0,
                    60));

    assertSame(failure, thrown.getCause());
    assertArrayEquals(new byte[32], derived);
  }
}
