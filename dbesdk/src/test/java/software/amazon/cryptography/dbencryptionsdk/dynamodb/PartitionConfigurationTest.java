// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * The beacon partition settings that the builders check on their own: the counts' 1 to 255 range
 * (the Smithy model's PartitionCount) and ConvertVersionWithSource's maximum and default checks.
 */
class PartitionConfigurationTest {

  private static StandardBeacon.Builder beacon() {
    return StandardBeacon.builder().name("b").bitLength(8);
  }

  private static BeaconConfig.Builder beaconConfig() {
    return BeaconConfig.builder()
        .standardBeacons(beacon().build())
        .keyStore(TestKeyStore.returning(new byte[32]))
        .keySource(BeaconKeySource.singleBeaconKey("k").cacheTtl(Duration.ofSeconds(1)).build());
  }

  private static String rejection(BeaconConfig.Builder config) {
    return assertThrowsExactly(InvalidConfigurationException.class, config::build).getMessage();
  }

  @Test
  void aBeaconsNumberOfPartitionsMustBeOneTo255() {
    assertEquals(
        "Beacon b has numberOfPartitions 0; it must be between 1 and 255.",
        assertThrowsExactly(
                InvalidConfigurationException.class, () -> beacon().numberOfPartitions(0).build())
            .getMessage());
    assertThrowsExactly(
        InvalidConfigurationException.class, () -> beacon().numberOfPartitions(256).build());
    assertEquals(
        OptionalInt.of(255), beacon().numberOfPartitions(255).build().numberOfPartitions());
    assertEquals(OptionalInt.of(1), beacon().numberOfPartitions(1).build().numberOfPartitions());
    assertEquals(OptionalInt.empty(), beacon().build().numberOfPartitions());
  }

  @Test
  void beaconsWithDifferentPartitionCountsDiffer() {
    StandardBeacon two = beacon().numberOfPartitions(2).build();

    assertNotEquals(beacon().build(), two);
    assertNotEquals(beacon().numberOfPartitions(3).build(), two);
    assertEquals(beacon().numberOfPartitions(2).build(), two);
    assertEquals(beacon().numberOfPartitions(2).build().hashCode(), two.hashCode());
    assertEquals(two, two.toBuilder().build());
    assertTrue(two.toString().contains("numberOfPartitions=2"), two.toString());
  }

  // Dafny's check is 0 <= max < 255 (ConfigToInfo.dfy 336), and the Dafny-era Java builder rejects
  // values below 1, so 1 to 254 are the values that work.
  @Test
  void theMaximumNumberOfPartitionsMustBeOneTo254() {
    String message =
        "Invalid maximumNumberOfPartitions specified, 255, must be 0 < maximumNumberOfPartitions < 255.";
    assertEquals(message, rejection(beaconConfig().maximumNumberOfPartitions(255)));
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().maximumNumberOfPartitions(0).build());
    assertEquals(
        254, beaconConfig().maximumNumberOfPartitions(254).build().maximumNumberOfPartitions());
    assertEquals(
        2, beaconConfig().maximumNumberOfPartitions(2).build().maximumNumberOfPartitions());
    assertEquals(1, beaconConfig().build().maximumNumberOfPartitions());
  }

  @Test
  void theDefaultNumberOfPartitionsMustBeBelowTheMaximum() {
    String message =
        "Invalid defaultNumberOfPartitions specified, 3, must be 0 < defaultNumberOfPartitions < maximumNumberOfPartitions.";
    assertEquals(
        message,
        rejection(beaconConfig().maximumNumberOfPartitions(3).defaultNumberOfPartitions(3)));
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().maximumNumberOfPartitions(3).defaultNumberOfPartitions(4).build());
    // With no maximum, the maximum is 1, so no default fits.
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().defaultNumberOfPartitions(1).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().maximumNumberOfPartitions(3).defaultNumberOfPartitions(0).build());
    BeaconConfig config =
        beaconConfig().maximumNumberOfPartitions(3).defaultNumberOfPartitions(2).build();
    assertEquals(2, config.defaultNumberOfPartitions());
    assertEquals(
        3, beaconConfig().maximumNumberOfPartitions(3).build().defaultNumberOfPartitions());
  }

  @Test
  void thePartitionSelectorIsKeptAndComparedByIdentity() {
    PartitionSelector first = (item, numberOfPartitions, logicalTableName) -> 0;
    PartitionSelector second = (item, numberOfPartitions, logicalTableName) -> 0;
    BeaconConfig config =
        beaconConfig().maximumNumberOfPartitions(2).partitionSelector(first).build();

    assertSame(first, config.partitionSelector().get());
    assertEquals(config, config.toBuilder().build());
    assertNotEquals(config, config.toBuilder().partitionSelector(second).build());
    assertFalse(beaconConfig().build().partitionSelector().isPresent());
  }

  @Test
  void beaconConfigsWithDifferentPartitionCountsDiffer() {
    BeaconConfig config =
        beaconConfig().maximumNumberOfPartitions(4).defaultNumberOfPartitions(2).build();

    assertEquals(config, config.toBuilder().build());
    assertEquals(config.hashCode(), config.toBuilder().build().hashCode());
    assertNotEquals(config, config.toBuilder().maximumNumberOfPartitions(5).build());
    assertNotEquals(config, config.toBuilder().defaultNumberOfPartitions(3).build());
    assertTrue(config.toString().contains("maximumNumberOfPartitions=4"), config.toString());
    assertTrue(config.toString().contains("defaultNumberOfPartitions=2"), config.toString());
  }

  // Equality compares the resolved counts, as for every defaulted value. An explicit default equal
  // to the maximum is rejected, so only the maximum can be compared this way.
  @Test
  void anUnsetMaximumEqualsAMaximumOfOne() {
    BeaconConfig unset = beaconConfig().build();
    BeaconConfig one = unset.toBuilder().maximumNumberOfPartitions(1).build();

    assertEquals(unset, one);
    assertEquals(unset.hashCode(), one.hashCode());
    assertEquals(unset.toString(), one.toString());
  }

  // A copy can go back to the default.
  @Test
  void aNullBeaconPartitionCountUnsetsIt() {
    StandardBeacon three = beacon().numberOfPartitions(3).build();

    StandardBeacon unset = three.toBuilder().numberOfPartitions(null).build();

    assertEquals(OptionalInt.empty(), unset.numberOfPartitions());
    assertEquals(beacon().build(), unset);
  }

  @Test
  void aNullMaximumUnsetsIt() {
    BeaconConfig five = beaconConfig().maximumNumberOfPartitions(5).build();

    BeaconConfig unset = five.toBuilder().maximumNumberOfPartitions(null).build();

    assertEquals(1, unset.maximumNumberOfPartitions());
  }

  // With the default unset again it follows the maximum.
  @Test
  void aNullDefaultUnsetsIt() {
    BeaconConfig withDefault =
        beaconConfig().maximumNumberOfPartitions(5).defaultNumberOfPartitions(2).build();

    BeaconConfig unset = withDefault.toBuilder().defaultNumberOfPartitions(null).build();

    assertEquals(5, unset.defaultNumberOfPartitions());
  }
}
