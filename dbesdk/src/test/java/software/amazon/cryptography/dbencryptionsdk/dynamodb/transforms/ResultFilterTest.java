// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;

class ResultFilterTest {

  private static BeaconVersion colorBeacon() {
    return BeaconVersion.of(
        Collections.singletonList(StandardBeaconHasher.create("color", 10, "color", false, 0)));
  }

  @Test
  void removesFalsePositivesFromTheBeaconSuperset() {
    // A beacon query matches on truncated hashes, so DynamoDB can return items whose
    // plaintext does not match. The output filter re-checks the plaintext and drops them.
    BeaconVersion version = colorBeacon();
    Map<String, AttributeValue> red =
        TestMaps.mapOf("id", AttributeValue.fromS("1"), "color", AttributeValue.fromS("red"));
    Map<String, AttributeValue> blue =
        TestMaps.mapOf("id", AttributeValue.fromS("2"), "color", AttributeValue.fromS("blue"));

    List<Map<String, AttributeValue>> kept =
        ResultFilter.filterResults(
            version,
            Arrays.asList(red, blue),
            null,
            "color = :c",
            null,
            Collections.singletonMap(":c", AttributeValue.fromS("red")),
            0);

    assertEquals(Collections.singletonList(red), kept);
  }

  @Test
  void recomputedPlainBeaconOverlaysAnyStoredBeaconAttribute() {
    // A decrypted item still carries its stored (keyed) aws_dbe_b_color. The filter must
    // recompute the keyless plain beacon from the plaintext and let it win, so the match
    // reflects the plaintext — not whatever hash happens to be stored.
    BeaconVersion version = colorBeacon();
    Map<String, AttributeValue> stored =
        TestMaps.mapOf(
            "id",
            AttributeValue.fromS("1"),
            "color",
            AttributeValue.fromS("red"),
            "aws_dbe_b_color",
            AttributeValue.fromS("a-stale-stored-hash"));

    List<Map<String, AttributeValue>> kept =
        ResultFilter.filterResults(
            version,
            Collections.singletonList(stored),
            null,
            "color = :c",
            null,
            Collections.singletonMap(":c", AttributeValue.fromS("red")),
            0);

    assertEquals(Collections.singletonList(stored), kept);
  }

  @Test
  void noExpressionReturnsItemsUnchanged() {
    BeaconVersion version = colorBeacon();
    Map<String, AttributeValue> item =
        Collections.singletonMap("color", AttributeValue.fromS("red"));
    List<Map<String, AttributeValue>> items = Collections.singletonList(item);
    assertTrue(ResultFilter.filterResults(version, items, null, null, null, null, 0) == items);
  }
}
