// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.security.SecureRandom;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.PartitionSelector;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.EncryptedTableResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.CallerComponents;

/** Chooses the partition an item is written to (DdbMiddlewareConfig.dfy GetRandomPartition). */
final class WritePartitions {

  private static final SecureRandom RANDOM = new SecureRandom();

  private final int numberOfPartitions;
  // Null for the default selector, which is the library's own and needs no conversion.
  private final PartitionSelector selector;
  private final String logicalTableName;
  private final EncryptedTableResource table;

  /**
   * @param numberOfPartitions the table's {@linkplain BeaconConfig#maximumNumberOfPartitions()
   *     maximum number of partitions}
   * @param selector the caller's selector; null for the default, a random partition
   */
  WritePartitions(
      int numberOfPartitions,
      PartitionSelector selector,
      String logicalTableName,
      String tableName) {
    this.numberOfPartitions = numberOfPartitions;
    this.selector = selector;
    this.logicalTableName = logicalTableName;
    this.table = EncryptedTableResource.of(tableName);
  }

  /** The table's maximum number of partitions. */
  int numberOfPartitions() {
    return numberOfPartitions;
  }

  /**
   * The partition to write {@code item} to: 0 with one partition, without calling a selector;
   * otherwise the selector's choice.
   *
   * @throws ValidationException if the selector returns a partition outside 0 to the number of
   *     partitions - 1
   */
  int partitionFor(Map<String, AttributeValue> item) {
    if (numberOfPartitions <= 1) {
      return 0;
    }
    if (selector == null) {
      return randomPartition();
    }
    int partition =
        CallerComponents.partitionNumber(
            selector, item, numberOfPartitions, logicalTableName, table);
    if (partition >= numberOfPartitions) {
      throw outOfRange(partition + " which should have been less than " + numberOfPartitions + ".");
    }
    if (partition < 0) {
      throw outOfRange(partition + " which should have been 0 or more.");
    }
    return partition;
  }

  // ConfigToInfo.dfy DefaultPartitionSelector: one random byte modulo the number of partitions.
  private int randomPartition() {
    return RANDOM.nextInt(256) % numberOfPartitions;
  }

  private static ValidationException outOfRange(String detail) {
    return ValidationException.builder().message("Partition Selector returned " + detail).build();
  }
}
