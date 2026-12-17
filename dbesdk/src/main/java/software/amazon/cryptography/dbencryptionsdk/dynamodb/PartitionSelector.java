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
 * and by {@code resolveVirtualFields} and {@code resolveCompoundBeacons} on {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms},
 * when {@link BeaconConfig#maximumNumberOfPartitions()} is more than 1. A partition outside 0 to
 * {@code numberOfPartitions - 1} fails the call with a {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException}, and a
 * write is not sent. An exception the selector throws fails the call as for the other components
 * you implement: a DB-ESDK exception reaches the caller unchanged; an MPL or AWS SDK exception
 * becomes the DB-ESDK exception of the same kind, with it as the cause; any other exception becomes
 * the cause of a {@link
 * software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException} whose
 * resource is the table.
 *
 * <p>It may be called from several threads at once, so an implementation must be thread-safe. It is
 * called on the thread that calls the library; through the interceptor, which accepts only the
 * synchronous client, that is the thread that makes the DynamoDB call.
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
  int partitionNumber(
      Map<String, AttributeValue> item, int numberOfPartitions, String logicalTableName);
}
