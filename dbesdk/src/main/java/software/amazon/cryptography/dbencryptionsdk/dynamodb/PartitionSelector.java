// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;

/**
 * Chooses the beacon partition each written item goes to. Set it with {@link
 * BeaconConfig.Builder#partitionSelector}; without one, each item goes to a random partition.
 *
 * <p>It is called for each item that PutItem, BatchWriteItem or a TransactWriteItems Put writes,
 * and for each ResolveAttributes call, when {@link BeaconConfig#maximumNumberOfPartitions()} is more
 * than 1. A partition outside 0 to {@code numberOfPartitions - 1} fails the call with a {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException}. An exception
 * the selector throws fails it too, with that exception as the cause: a {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException} whose
 * resource is the table, unless the exception is already a DB-ESDK or AWS SDK exception, which keeps
 * its kind. The call is not sent.
 */
@FunctionalInterface
public interface PartitionSelector {
  /**
   * The partition to write {@code item} to.
   *
   * @param item the item as the caller wrote it, before encryption
   * @param numberOfPartitions the table's {@linkplain BeaconConfig#maximumNumberOfPartitions()
   *     maximum number of partitions}
   * @param logicalTableName the table's logical name
   * @return a partition from 0 to {@code numberOfPartitions - 1}
   */
  int partitionNumber(Map<String, AttributeValue> item, int numberOfPartitions, String logicalTableName);
}
