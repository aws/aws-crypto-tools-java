// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.DeleteRequest;
import software.amazon.awssdk.services.dynamodb.model.Put;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItem;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.WriteRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.PartitionSelector;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.EncryptedTableResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyDerivation;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * The partition each written item's beacons are computed for (DdbMiddlewareConfig.dfy
 * GetRandomPartition, called by the PutItem, BatchWriteItem, TransactWriteItems and
 * ResolveAttributes transforms).
 */
class PartitionWritePathTest {

  private static final String TABLE = "table";
  private static final String LOGICAL_TABLE = "logical";
  private static final byte[] BEACON_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
  private static final Map<String, AttributeValue> ITEM =
      TestMaps.mapOf("pk", AttributeValue.fromS("key"), "secret", AttributeValue.fromS("alpha"));

  private static DynamoDbEncryptionTransforms transforms(BeaconConfig.Builder beacons) {
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .logicalTableName(LOGICAL_TABLE)
                .schema(
                    ItemEncryptionSchema.builder()
                        .partitionKeyName("pk")
                        .encryptAndSign("secret")
                        .build())
                .keyring(
                    RawAesKeyring.builder()
                        .keyNamespace("ns")
                        .keyName("name")
                        .wrappingKey(new byte[32])
                        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                        .build())
                .beaconConfig(beacons.build())
                .build())
        .build();
  }

  private static BeaconConfig.Builder beacons(StandardBeacon beacon) {
    return BeaconConfig.builder()
        .standardBeacons(beacon)
        .keyStore(TestKeyStore.returning(BEACON_KEY))
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static BeaconConfig.Builder secretBeacon() {
    return beacons(StandardBeacon.builder().name("secret").bitLength(16).build());
  }

  private static PutItemRequest put() {
    return PutItemRequest.builder().tableName(TABLE).item(ITEM).build();
  }

  private static AttributeValue putBeacon(DynamoDbEncryptionTransforms transforms) {
    return transforms.putItemInputTransform(put()).item().get("aws_dbe_b_secret");
  }

  // The beacon "secret" over the item's value, hashed for {@code partition} with {@code count}
  // partitions.
  private static AttributeValue expectedBeacon(int count, int partition) {
    return StandardBeaconHasher.create("secret", 16, "secret", false, count)
        .getHash(ITEM, BeaconKeyDerivation.deriveBeaconKey(BEACON_KEY, "secret"), partition)
        .get();
  }

  @Test
  void theSelectorsPartitionIsTheOneTheBeaconIsHashedFor() {
    List<Object[]> calls = new ArrayList<>();
    PartitionSelector second =
        (item, numberOfPartitions, logicalTableName) -> {
          calls.add(new Object[] {item, numberOfPartitions, logicalTableName});
          return 2;
        };

    AttributeValue beacon =
        putBeacon(
            transforms(secretBeacon().maximumNumberOfPartitions(3).partitionSelector(second)));

    assertEquals(expectedBeacon(3, 2), beacon);
    assertNotEquals(expectedBeacon(3, 0), beacon);
    assertEquals(1, calls.size());
    assertEquals(ITEM, calls.get(0)[0]);
    assertEquals(3, calls.get(0)[1]);
    assertEquals(LOGICAL_TABLE, calls.get(0)[2]);
  }

  // A beacon with fewer partitions than the table hashes partition % its count (Beacon.dfy
  // constrained_partition): partition 3 of a 2-partition beacon is its partition 1.
  @Test
  void aBeaconWithItsOwnCountHashesThePartitionModuloThatCount() {
    StandardBeacon twoPartitions =
        StandardBeacon.builder().name("secret").bitLength(16).numberOfPartitions(2).build();

    AttributeValue beacon =
        putBeacon(
            transforms(
                beacons(twoPartitions)
                    .maximumNumberOfPartitions(4)
                    .partitionSelector((item, count, name) -> 3)));

    assertEquals(expectedBeacon(2, 1), beacon);
  }

  @Test
  void withOnePartitionTheSelectorIsNotCalled() {
    PartitionSelector failing =
        (item, numberOfPartitions, logicalTableName) -> {
          throw new IllegalStateException("called");
        };

    AttributeValue beacon = putBeacon(transforms(secretBeacon().partitionSelector(failing)));

    assertEquals(expectedBeacon(1, 0), beacon);
  }

  @Test
  void aDeleteChoosesNoPartition() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(2)
                .partitionSelector(
                    (item, count, name) -> {
                      throw new IllegalStateException("called");
                    }));
    WriteRequest delete =
        WriteRequest.builder()
            .deleteRequest(
                DeleteRequest.builder()
                    .key(Collections.singletonMap("pk", AttributeValue.fromS("key")))
                    .build())
            .build();

    BatchWriteItemRequest written =
        transforms.batchWriteItemInputTransform(
            BatchWriteItemRequest.builder()
                .requestItems(Collections.singletonMap(TABLE, Collections.singletonList(delete)))
                .build());

    assertEquals(Collections.singletonList(delete), written.requestItems().get(TABLE));
  }

  @Test
  void aPartitionNotBelowTheMaximumIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(3)
                .partitionSelector((item, count, name) -> count));

    ValidationException rejected =
        assertThrowsExactly(
            ValidationException.class, () -> transforms.putItemInputTransform(put()));
    assertEquals(
        "Partition Selector returned 3 which should have been less than 3.", rejected.getMessage());
  }

  @Test
  void aNegativePartitionIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(3)
                .partitionSelector((item, count, name) -> -1));

    ValidationException rejected =
        assertThrowsExactly(
            ValidationException.class, () -> transforms.putItemInputTransform(put()));
    assertEquals(
        "Partition Selector returned -1 which should have been 0 or more.", rejected.getMessage());
  }

  @Test
  void aSelectorThatThrowsFailsTheWriteAsACustomComponentOfTheTable() {
    IllegalStateException failure = new IllegalStateException("no partition for this item");
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(2)
                .partitionSelector(
                    (item, count, name) -> {
                      throw failure;
                    }));

    CustomComponentException rejected =
        assertThrowsExactly(
            CustomComponentException.class, () -> transforms.putItemInputTransform(put()));
    assertSame(failure, rejected.getCause());
    assertEquals(EncryptedTableResource.of(TABLE), rejected.resource().get());
  }

  @Test
  void eachBatchWriteAndTransactWritePutGetsItsOwnPartition() {
    AtomicInteger next = new AtomicInteger();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(3)
                .partitionSelector((item, count, name) -> next.getAndIncrement() % count));
    WriteRequest batchPut =
        WriteRequest.builder().putRequest(PutRequest.builder().item(ITEM).build()).build();
    TransactWriteItem transactPut =
        TransactWriteItem.builder().put(Put.builder().tableName(TABLE).item(ITEM).build()).build();

    List<WriteRequest> batch =
        transforms
            .batchWriteItemInputTransform(
                BatchWriteItemRequest.builder()
                    .requestItems(
                        Collections.singletonMap(TABLE, Arrays.asList(batchPut, batchPut)))
                    .build())
            .requestItems()
            .get(TABLE);
    List<TransactWriteItem> transact =
        transforms
            .transactWriteItemsInputTransform(
                TransactWriteItemsRequest.builder().transactItems(transactPut).build())
            .transactItems();

    assertEquals(expectedBeacon(3, 0), batch.get(0).putRequest().item().get("aws_dbe_b_secret"));
    assertEquals(expectedBeacon(3, 1), batch.get(1).putRequest().item().get("aws_dbe_b_secret"));
    assertEquals(expectedBeacon(3, 2), transact.get(0).put().item().get("aws_dbe_b_secret"));
    assertEquals(3, next.get());
  }

  @Test
  void resolvingAttributesCallsTheSelector() {
    IllegalStateException failure = new IllegalStateException("no partition for this item");
    DynamoDbEncryptionTransforms transforms =
        transforms(
            secretBeacon()
                .maximumNumberOfPartitions(2)
                .partitionSelector(
                    (item, count, name) -> {
                      throw failure;
                    }));

    CustomComponentException rejected =
        assertThrowsExactly(
            CustomComponentException.class, () -> transforms.resolveVirtualFields(TABLE, ITEM));
    assertSame(failure, rejected.getCause());
  }

  // The default selector (ConfigToInfo.dfy DefaultPartitionSelector) picks a random partition below
  // the maximum. A beacon can't show a partition at or above the maximum (it hashes partition % its
  // count), so the partitions are checked directly.
  @Test
  void theDefaultSelectorChoosesEveryPartitionBelowTheMaximumAndNoOther() {
    WritePartitions partitions = new WritePartitions(3, null, LOGICAL_TABLE, TABLE);
    boolean[] seen = new boolean[3];

    for (int write = 0; write < 200; write++) {
      int partition = partitions.partitionFor(ITEM);
      assertTrue(partition >= 0 && partition < 3, "partition " + partition);
      seen[partition] = true;
    }

    assertEquals(Arrays.asList(true, true, true), Arrays.asList(seen[0], seen[1], seen[2]));
  }
}
