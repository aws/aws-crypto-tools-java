// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Collections;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/** What each beacon configuration builder rejects on its own, before a table is configured. */
class BeaconConfigBuildersTest {

  @Test
  void aBitLengthOutsideOneTo63IsRejected() {
    assertThrows(
        InvalidConfigurationException.class,
        () -> StandardBeacon.builder().name("b").bitLength(0).build());
    assertThrows(
        InvalidConfigurationException.class,
        () -> StandardBeacon.builder().name("b").bitLength(64).build());
    assertEquals(63, StandardBeacon.builder().name("b").bitLength(63).build().bitLength());
    assertEquals(1, StandardBeacon.builder().name("b").bitLength(1).build().bitLength());
  }

  @Test
  void aBeaconWithoutABitLengthIsRejected() {
    InvalidConfigurationException e =
        assertThrows(
            InvalidConfigurationException.class, () -> StandardBeacon.builder().name("b").build());
    assertEquals("Missing value for required field `bitLength`", e.getMessage());
  }

  @Test
  void aBeaconOverAVirtualFieldTakesItsNameAsNameAndLocation() {
    VirtualField field =
        VirtualField.builder().name("v").parts(VirtualPart.builder().location("a").build()).build();

    StandardBeacon beacon = StandardBeacon.builder().virtualField(field).bitLength(5).build();

    assertEquals("v", beacon.name());
    assertEquals("v", beacon.location());
    assertEquals(Optional.of(field), beacon.virtualField());
    // Renaming the beacon keeps hashing the field.
    assertEquals("v", beacon.toBuilder().name("renamed").build().location());
    assertEquals(
        Optional.empty(), StandardBeacon.builder().name("b").bitLength(5).build().virtualField());
  }

  // Either setter says where the value comes from, so a beacon given both is a mistake whichever
  // way round.
  @Test
  void aBeaconGivenBothAVirtualFieldAndALocationIsRejected() {
    VirtualField field =
        VirtualField.builder().name("v").parts(VirtualPart.builder().location("a").build()).build();
    String message =
        "Beacon v is given both a virtual field and a location. Use virtualField(...) or location(...), not both.";

    InvalidConfigurationException fieldFirst =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> StandardBeacon.builder().virtualField(field).location("v").bitLength(5).build());
    assertEquals(message, fieldFirst.getMessage());
    InvalidConfigurationException locationFirst =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> StandardBeacon.builder().location("a").virtualField(field).bitLength(5).build());
    assertEquals(message, locationFirst.getMessage());
  }

  @Test
  void aCacheTtlThatIsNotWholePositiveSecondsIsRejected() {
    assertThrows(
        InvalidConfigurationException.class,
        () -> BeaconKeySource.singleBeaconKey("k").cacheTtl(Duration.ofMillis(1500)).build());
    assertThrows(
        InvalidConfigurationException.class,
        () -> BeaconKeySource.singleBeaconKey("k").cacheTtl(Duration.ZERO).build());
    assertThrows(
        InvalidConfigurationException.class,
        () ->
            BeaconKeySource.singleBeaconKey("k")
                .cacheTtl(Duration.ofSeconds(Integer.MAX_VALUE + 1L))
                .build());
    assertEquals(
        Duration.ofSeconds(1),
        BeaconKeySource.singleBeaconKey("k").cacheTtl(Duration.ofSeconds(1)).build().cacheTtl());
  }

  @Test
  void anEmptyPrefixIsRejected() {
    StandardBeacon beacon = StandardBeacon.builder().name("b").bitLength(8).build();

    assertThrows(
        InvalidConfigurationException.class,
        () -> EncryptedPart.builder().beacon(beacon).prefix("").build());
    assertThrows(
        InvalidConfigurationException.class,
        () -> SignedPart.builder().name("s").prefix("").build());
  }

  @Test
  void anEmptyConstructorListIsRejectedButNoneMeansTheDefault() {
    CompoundBeacon.Builder builder = CompoundBeacon.builder().name("c").separator('.');

    assertTrue(builder.build().constructors().isEmpty());
    assertThrows(
        InvalidConfigurationException.class,
        () -> builder.constructors(Collections.emptyList()).build());
    assertThrows(InvalidConfigurationException.class, () -> CompoundBeaconConstructor.of());
  }

  @Test
  void anOptionalListSetEmptyIsRejected() {
    SignedPart part = SignedPart.builder().name("s").prefix("S-").build();
    CompoundBeacon.Builder compound = CompoundBeacon.builder().name("c").separator('.');

    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> compound.signed(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> compound.signed(part).encrypted(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> VirtualPart.builder().location("a").transformations(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().signedParts(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().encryptedParts(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().compoundBeacons(Collections.emptyList()).build());
    assertThrowsExactly(
        InvalidConfigurationException.class,
        () -> beaconConfig().virtualFields(Collections.emptyList()).build());
    assertEquals(
        Collections.singletonList(part),
        CompoundBeacon.builder().name("c").separator('.').signed(part).build().signed());
  }

  private static BeaconConfig.Builder beaconConfig() {
    return BeaconConfig.builder()
        .standardBeacons(StandardBeacon.builder().name("b").bitLength(8).build())
        .keyStore(TestKeyStore.returning(new byte[32]))
        .keySource(BeaconKeySource.singleBeaconKey("k").cacheTtl(Duration.ofSeconds(1)).build());
  }

  @Test
  void aBeaconConfigWithoutAStandardBeaconIsRejected() {
    InvalidConfigurationException e =
        assertThrows(InvalidConfigurationException.class, () -> BeaconConfig.builder().build());
    assertEquals("Missing value for required field `standardBeacons`", e.getMessage());
  }

  @Test
  void theListsCannotBeChangedThroughTheirGetters() {
    SignedPart part = SignedPart.builder().name("s").prefix("S-").build();
    CompoundBeacon beacon = CompoundBeacon.builder().name("c").separator('.').signed(part).build();

    assertThrows(UnsupportedOperationException.class, () -> beacon.signed().add(part));
  }

  @Test
  void aSignedPartWithoutALocationReadsTheAttributeOfItsName() {
    assertFalse(SignedPart.builder().name("a.b").prefix("S-").build().location().isPresent());
  }
}
