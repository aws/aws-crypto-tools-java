// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestStrings;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/** {@link DynamoDbEncryptionTransforms#numberOfQueries} (GetNumberOfQueries.dfy {@code Get}). */
class NumberOfQueriesTest {

  private static final String TABLE = "table";
  private static final byte[] BEACON_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

  private static DynamoDbEncryptionTransforms transforms(BeaconConfig.Builder beacons) {
    DynamoDbTableEncryptionConfig.Builder config =
        DynamoDbTableEncryptionConfig.builder()
            .tableName(TABLE)
            .schema(
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .encryptAndSign("std2")
                    .build())
            .keyring(
                RawAesKeyring.builder()
                    .keyNamespace("ns")
                    .keyName("name")
                    .wrappingKey(new byte[32])
                    .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                    .build());
    if (beacons != null) {
      config.beaconConfig(beacons.build());
    }
    return DynamoDbEncryptionTransforms.builder().tableConfigs(config.build()).build();
  }

  private static BeaconConfig.Builder beacons(StandardBeacon beacon) {
    return BeaconConfig.builder()
        .standardBeacons(beacon)
        .keyStore(TestKeyStore.returning(BEACON_KEY))
        .keySource(BeaconKeySource.singleBeaconKey("foo").cacheTtl(Duration.ofSeconds(42)).build());
  }

  private static QueryRequest query(
      String table, String keyCondition, Map<String, AttributeValue> values) {
    return QueryRequest.builder()
        .tableName(table)
        .keyConditionExpression(keyCondition)
        .expressionAttributeValues(values)
        .build();
  }

  private static final Map<String, AttributeValue> STD2_VALUE =
      Collections.singletonMap(":std2", AttributeValue.fromS("abc"));

  // BeaconPartition.dfy TestNumberOfQueriesPartition5's first case: a beacon with no partitions
  // configured on a table with one partition.
  @Test
  void aBeaconOnATableWithOnePartitionNeedsOneQuery() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(StandardBeacon.builder().name("std2").bitLength(24).build()));

    assertEquals(1, transforms.numberOfQueries(query(TABLE, "std2 = :std2", STD2_VALUE)));
  }

  // BeaconPartition.dfy 640-665: an unconstrained beacon takes the default (3), not the maximum
  // (10).
  @Test
  void aBeaconWithNoPartitionsSetTakesTheDefault() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons(StandardBeacon.builder().name("std2").bitLength(24).build())
                .maximumNumberOfPartitions(10)
                .defaultNumberOfPartitions(3));

    assertEquals(3, transforms.numberOfQueries(query(TABLE, "std2 = :std2", STD2_VALUE)));
  }

  @Test
  void aBeaconWithFivePartitionsNeedsFiveQueries() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons(
                    StandardBeacon.builder()
                        .name("std2")
                        .bitLength(24)
                        .numberOfPartitions(5)
                        .build())
                .maximumNumberOfPartitions(10));

    assertEquals(5, transforms.numberOfQueries(query(TABLE, "std2 = :std2", STD2_VALUE)));
  }

  // The count has no partition extraction, so a named partition is not looked at.
  @Test
  void aNamedPartitionIsIgnored() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons(
                    StandardBeacon.builder()
                        .name("std2")
                        .bitLength(24)
                        .numberOfPartitions(5)
                        .build())
                .maximumNumberOfPartitions(10));
    Map<String, AttributeValue> values =
        TestMaps.mapOf(
            ":std2",
            AttributeValue.fromS("abc"),
            ":aws_dbe_partition",
            AttributeValue.fromS("not a number"));

    assertEquals(5, transforms.numberOfQueries(query(TABLE, "std2 = :std2", values)));
  }

  // GetNumberOfQueries.dfy returns 1 before looking at the request, so even an over-long key
  // condition is not checked.
  @Test
  void anUnconfiguredTableNeedsOneQueryWithoutAnyCheck() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons(
                    StandardBeacon.builder()
                        .name("std2")
                        .bitLength(24)
                        .numberOfPartitions(5)
                        .build())
                .maximumNumberOfPartitions(10));

    assertEquals(
        1, transforms.numberOfQueries(query("other", TestStrings.repeat("a", 4097), null)));
  }

  @Test
  void aTableWithNoBeaconsNeedsOneQueryWithoutAnyCheck() {
    DynamoDbEncryptionTransforms transforms = transforms(null);

    assertEquals(1, transforms.numberOfQueries(query(TABLE, TestStrings.repeat("a", 4097), null)));
  }

  @Test
  void anOverLongKeyConditionIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(StandardBeacon.builder().name("std2").bitLength(24).build()));

    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () ->
                transforms.numberOfQueries(
                    query(TABLE, TestStrings.repeat("a", 4097), STD2_VALUE)));

    assertEquals(
        "KeyConditionExpression exceeds maximum length of 4096 characters.", thrown.getMessage());
  }

  // DDBSupport.dfy checks the length before GetNumQueries returns 1 for a query with no values.
  @Test
  void anOverLongKeyConditionWithNoValuesIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(StandardBeacon.builder().name("std2").bitLength(24).build()));

    assertThrowsExactly(
        UnsupportedRequestException.class,
        () -> transforms.numberOfQueries(query(TABLE, TestStrings.repeat("a", 4097), null)));
  }

  @Test
  void aKeyConditionOfExactlyTheMaximumLengthIsCounted() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons(
                    StandardBeacon.builder()
                        .name("std2")
                        .bitLength(24)
                        .numberOfPartitions(5)
                        .build())
                .maximumNumberOfPartitions(10));
    String keyCondition = "std2 = :std2" + TestStrings.repeat(" ", 4096 - "std2 = :std2".length());

    assertEquals(5, transforms.numberOfQueries(query(TABLE, keyCondition, STD2_VALUE)));
  }
}
