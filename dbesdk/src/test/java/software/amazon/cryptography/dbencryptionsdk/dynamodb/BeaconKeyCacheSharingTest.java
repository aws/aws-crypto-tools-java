// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;
import software.amazon.cryptography.materialproviders.cache.DefaultCache;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * Two tables share beacon keys only when they use one cache and the same partition ID, as Dafny's
 * cache identifier includes the partition ID (SearchInfo.dfy getKeysCache).
 */
class BeaconKeyCacheSharingTest {

  @Test
  void tablesWithOneCacheAndOnePartitionIdReadTheBeaconKeyOnce() {
    TestKeyStore keyStore = TestKeyStore.returning(new byte[32]);
    CryptographicMaterialsCache cache = DefaultCache.builder().entryCapacity(10).build();

    writeToBoth(keyStore, cache, "p", "p");

    assertEquals(1, keyStore.beaconKeyReads());
  }

  @Test
  void tablesWithOneCacheAndDifferentPartitionIdsReadItEach() {
    TestKeyStore keyStore = TestKeyStore.returning(new byte[32]);
    CryptographicMaterialsCache cache = DefaultCache.builder().entryCapacity(10).build();

    writeToBoth(keyStore, cache, "p", "q");

    assertEquals(2, keyStore.beaconKeyReads());
  }

  private static void writeToBoth(
      TestKeyStore keyStore, CryptographicMaterialsCache cache, String firstId, String secondId) {
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                table("a", keyStore, cache, firstId), table("b", keyStore, cache, secondId))
            .build();
    for (String table : new String[] {"a", "b"}) {
      transforms.putItemInputTransform(
          PutItemRequest.builder()
              .tableName(table)
              .item(
                  TestMaps.mapOf(
                      "pk", AttributeValue.fromS("k"), "secret", AttributeValue.fromS("v")))
              .build());
    }
  }

  private static DynamoDbTableEncryptionConfig table(
      String name, TestKeyStore keyStore, CryptographicMaterialsCache cache, String partitionId) {
    return DynamoDbTableEncryptionConfig.builder()
        .tableName(name)
        .schema(
            ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").build())
        .keyring(
            RawAesKeyring.builder()
                .keyNamespace("ns")
                .keyName("name")
                .wrappingKey(new byte[32])
                .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                .build())
        .beaconConfig(
            BeaconConfig.builder()
                .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
                .keyStore(keyStore)
                .keySource(
                    BeaconKeySource.singleBeaconKey("beacon-key")
                        .cacheTtl(Duration.ofSeconds(60))
                        .cache(cache)
                        .partitionId(partitionId)
                        .build())
                .build())
        .build();
  }
}
