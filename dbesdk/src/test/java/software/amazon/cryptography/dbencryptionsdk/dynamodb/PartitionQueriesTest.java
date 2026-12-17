// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * The queries {@link DynamoDbTableEncryptionConfig#partitionQueries} plans for a key condition on a
 * partitioned beacon: one per query the beacons need, each naming its partition.
 */
class PartitionQueriesTest {

  private static final String TABLE = "table";
  private static final String PARTITION = ":aws_dbe_partition";
  private static final byte[] BEACON_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

  private static DynamoDbTableEncryptionConfig config(BeaconConfig.Builder beacons) {
    DynamoDbTableEncryptionConfig.Builder config =
        DynamoDbTableEncryptionConfig.builder()
            .tableName(TABLE)
            .schema(
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .encryptAndSign("secret")
                    .encryptAndSign("other")
                    .signOnly("plain")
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
    return config.build();
  }

  private static BeaconConfig.Builder beacons(TestKeyStore keyStore, StandardBeacon... standard) {
    return BeaconConfig.builder()
        .standardBeacons(standard)
        .keyStore(keyStore)
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static BeaconConfig.Builder beacons(StandardBeacon... standard) {
    return beacons(TestKeyStore.returning(BEACON_KEY), standard);
  }

  private static StandardBeacon secretBeacon(int partitions) {
    return StandardBeacon.builder()
        .name("secret")
        .bitLength(16)
        .numberOfPartitions(partitions)
        .build();
  }

  private static QueryRequest query(String keyCondition, Map<String, AttributeValue> values) {
    return QueryRequest.builder()
        .tableName(TABLE)
        .indexName("index")
        .keyConditionExpression(keyCondition)
        .expressionAttributeValues(values)
        .build();
  }

  private static Map<String, AttributeValue> withPartition(
      Map<String, AttributeValue> values, int partition) {
    Map<String, AttributeValue> expected = new LinkedHashMap<>(values);
    expected.put(PARTITION, AttributeValue.fromN(Integer.toString(partition)));
    return expected;
  }

  @Test
  void aQueryOnABeaconWithThreePartitionsBecomesThreeQueriesEachNamingItsPartition() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    Map<String, AttributeValue> values =
        Collections.singletonMap(":s", AttributeValue.fromS("alpha"));
    QueryRequest query = query("secret = :s", values);

    List<QueryRequest> queries = config.partitionQueries(query);

    assertEquals(3, queries.size());
    for (int partition = 0; partition < 3; partition++) {
      QueryRequest expected =
          query.toBuilder().expressionAttributeValues(withPartition(values, partition)).build();
      assertEquals(expected, queries.get(partition));
    }
  }

  // Each planned query is one the query path accepts for its partition, so planning never asks
  // for a partition the query path counts as past the last query.
  @Test
  void everyPlannedQueryIsAcceptedByTheQueryPath() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder().tableConfigs(config).build();

    List<QueryRequest> queries =
        config.partitionQueries(
            query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("a"))));

    for (QueryRequest planned : queries) {
      assertEquals(
          "aws_dbe_b_secret = :s",
          transforms.queryInputTransform(planned).keyConditionExpression());
    }
  }

  // A key condition on no partitioned beacon needs one query; with a maximum above 1 it still names
  // partition 0, which the query path requires when an expression names an encrypted attribute.
  @Test
  void aQueryOnNoPartitionedBeaconIsOneQueryForPartitionZero() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    Map<String, AttributeValue> values = Collections.singletonMap(":p", AttributeValue.fromS("x"));
    QueryRequest query = query("plain = :p", values);

    List<QueryRequest> queries = config.partitionQueries(query);

    assertEquals(
        Collections.singletonList(
            query.toBuilder().expressionAttributeValues(withPartition(values, 0)).build()),
        queries);
  }

  @Test
  void aQueryWithNoValuesGetsValuesHoldingOnlyThePartition() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    QueryRequest query = query(null, null);

    List<QueryRequest> queries = config.partitionQueries(query);

    assertEquals(
        Collections.singletonList(
            query.toBuilder()
                .expressionAttributeValues(withPartition(Collections.emptyMap(), 0))
                .build()),
        queries);
  }

  @Test
  void withOnePartitionTheQueryIsReturnedUnchanged() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(StandardBeacon.builder().name("secret").bitLength(16).build()));
    QueryRequest query =
        query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("alpha")));

    List<QueryRequest> queries = config.partitionQueries(query);

    assertEquals(1, queries.size());
    assertSame(query, queries.get(0));
  }

  @Test
  void withOnePartitionTheKeyConditionIsStillChecked() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(StandardBeacon.builder().name("secret").bitLength(16).build()));
    QueryRequest query =
        query("secret = :s", Collections.singletonMap(":other", AttributeValue.fromS("alpha")));

    assertThrowsExactly(UnsupportedRequestException.class, () -> config.partitionQueries(query));
  }

  // Two beacons with 2 and 3 partitions: partition p of the query reads p % 2 of one and p % 3 of
  // the other, so 6 queries cover every pair.
  @Test
  void twoPartitionedBeaconsNeedTheLeastCommonMultipleOfTheirCounts() {
    DynamoDbTableEncryptionConfig config =
        config(
            beacons(
                    secretBeacon(2),
                    StandardBeacon.builder()
                        .name("other")
                        .bitLength(16)
                        .numberOfPartitions(3)
                        .build())
                .maximumNumberOfPartitions(8));
    QueryRequest query =
        query(
            "secret = :s AND other = :o",
            TestMaps.mapOf(":s", AttributeValue.fromS("a"), ":o", AttributeValue.fromS("b")));

    assertEquals(6, config.partitionQueries(query).size());
  }

  @Test
  void aTableWithNoBeaconsReturnsTheQueryUnchanged() {
    DynamoDbTableEncryptionConfig config = config(null);
    QueryRequest query =
        query("pk = :p", Collections.singletonMap(":p", AttributeValue.fromS("x")));

    List<QueryRequest> queries = config.partitionQueries(query);

    assertEquals(1, queries.size());
    assertSame(query, queries.get(0));
  }

  @Test
  void aQueryForAnotherTableIsRejected() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    QueryRequest query =
        query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("a"))).toBuilder()
            .tableName("other")
            .build();

    ValidationException thrown =
        assertThrowsExactly(ValidationException.class, () -> config.partitionQueries(query));

    assertEquals("No table configuration for table other", thrown.getMessage());
  }

  @Test
  void aQueryThatAlreadyNamesAPartitionIsRejected() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    QueryRequest query =
        query(
            "secret = :s",
            TestMaps.mapOf(":s", AttributeValue.fromS("a"), PARTITION, AttributeValue.fromN("1")));

    ValidationException thrown =
        assertThrowsExactly(ValidationException.class, () -> config.partitionQueries(query));

    assertEquals(
        "The query already holds "
            + PARTITION
            + "; partitionQueries adds it to each query it returns.",
        thrown.getMessage());
  }

  // The named partition is rejected before the one-partition shortcut returns the query.
  @Test
  void withOnePartitionAQueryThatAlreadyNamesAPartitionIsRejected() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(StandardBeacon.builder().name("secret").bitLength(16).build()));
    QueryRequest query =
        query(
            "secret = :s",
            TestMaps.mapOf(":s", AttributeValue.fromS("a"), PARTITION, AttributeValue.fromN("0")));

    assertThrowsExactly(ValidationException.class, () -> config.partitionQueries(query));
  }

  @Test
  void aKeyConditionValueMissingFromTheValuesIsRejected() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));
    QueryRequest query =
        query("secret = :s", Collections.singletonMap(":other", AttributeValue.fromS("a")));

    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class, () -> config.partitionQueries(query));

    assertEquals(":s not found in ExpressionAttributeValueMap", thrown.getMessage());
  }

  // ConfigToInfo.dfy checks a beacon's partitions against the maximum when the beacons are
  // converted, not when the configuration is built.
  @Test
  void aConfigurationTheBeaconConversionRejectsFailsTheSameWay() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(4)).maximumNumberOfPartitions(4));
    QueryRequest query =
        query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("a")));

    InvalidConfigurationException fromTransforms =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> DynamoDbEncryptionTransforms.builder().tableConfigs(config).build());
    InvalidConfigurationException fromPlanning =
        assertThrowsExactly(
            InvalidConfigurationException.class, () -> config.partitionQueries(query));

    assertEquals(fromTransforms.getMessage(), fromPlanning.getMessage());
  }

  // Planning reads only the configuration: a key store that fails every call is never reached.
  @Test
  void planningDoesNotUseTheKeyStore() {
    TestKeyStore keyStore =
        TestKeyStore.failingKeyStoreInfo(new IllegalStateException("no key store"));
    DynamoDbTableEncryptionConfig config =
        config(beacons(keyStore, secretBeacon(3)).maximumNumberOfPartitions(4));

    List<QueryRequest> queries =
        config.partitionQueries(
            query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("a"))));

    assertEquals(3, queries.size());
    assertEquals(0, keyStore.beaconKeyReads());
  }

  @Test
  void theReturnedListCannotBeChanged() {
    DynamoDbTableEncryptionConfig config =
        config(beacons(secretBeacon(3)).maximumNumberOfPartitions(4));

    List<QueryRequest> queries =
        config.partitionQueries(
            query("secret = :s", Collections.singletonMap(":s", AttributeValue.fromS("a"))));

    assertThrows(UnsupportedOperationException.class, () -> queries.remove(0));
  }
}
