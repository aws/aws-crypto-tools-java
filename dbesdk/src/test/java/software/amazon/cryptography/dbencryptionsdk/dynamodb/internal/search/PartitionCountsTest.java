// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/** Util.dfy lcmPartition, as GetNumQueries and lcmSeq apply it to each further beacon count. */
class PartitionCountsTest {

  @Test
  void countsCombineToTheirLeastCommonMultipleAtMostTheMaximum() {
    // {so far, count, maximum, expected}
    int[][] cases = {
      { 1, 1, 8, 1 },
      { 3, 1, 8, 3 },
      { 3, 3, 8, 3 },
      { 1, 4, 8, 4 },
      { 2, 3, 8, 6 },
      { 4, 6, 24, 12 },
      { 4, 6, 12, 12 },
      { 4, 6, 10, 10 },
      { 2, 8, 8, 8 },
      { 8, 3, 8, 8 },
      { 2, 4, 8, 4 },
    };
    for (int[] c : cases) {
      assertEquals(c[3], PartitionCounts.combine(c[0], c[1], c[2]), c[0] + ", " + c[1] + " under " + c[2]);
    }
  }
}
