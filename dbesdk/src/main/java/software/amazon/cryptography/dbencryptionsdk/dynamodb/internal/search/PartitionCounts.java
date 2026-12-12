// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

/**
 * How many queries cover every partition of several beacons, capped at the table's maximum
 * number of partitions (DynamoDbEncryptionUtil {@code lcmPartition} and {@code lcmSeq}, Util.dfy).
 * A query for partition {@code p} of a beacon with {@code n} partitions hashes with {@code p % n},
 * so the least common multiple of the counts is the number of distinct queries.
 */
public final class PartitionCounts {

  private PartitionCounts() {}

  /**
   * How many queries cover one beacon with {@code numberOfPartitions} partitions: that count, at
   * most {@code maximum}. A beacon built with 0 partitions hashes each partition as it is, so it
   * needs {@code maximum}; a configured beacon always has 1 or more.
   */
  public static int queriesFor(int numberOfPartitions, int maximum) {
    return numberOfPartitions == 0 ? maximum : Math.min(numberOfPartitions, maximum);
  }

  /**
   * {@code soFar} combined with one more beacon's {@code count}: unchanged when {@code count} is 1
   * or equal to {@code soFar}, otherwise their least common multiple, capped at {@code maximum}.
   */
  public static int combine(int soFar, int count, int maximum) {
    if (count == 1 || count == soFar) {
      return soFar;
    }
    if (soFar == 1 || count == maximum) {
      return Math.min(count, maximum);
    }
    if (soFar == maximum) {
      return Math.min(soFar, maximum);
    }
    long lcm = (long) (soFar / gcd(soFar, count)) * count;
    return lcm < maximum ? (int) lcm : maximum;
  }

  private static int gcd(int a, int b) {
    while (b != 0) {
      int remainder = a % b;
      a = b;
      b = remainder;
    }
    return a;
  }
}
