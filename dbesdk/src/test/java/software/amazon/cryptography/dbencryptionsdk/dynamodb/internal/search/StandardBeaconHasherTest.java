// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.DynamoDbStructuredConverter;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;

class StandardBeaconHasherTest {

  // The HMAC-SHA384-first-8 of value [1,2,3] under key [1,2], from test/Beacon.dfy.
  private static final byte[] HMAC_OF_123 = {
    0x27,
    (byte) 0x93,
    (byte) 0x93,
    (byte) 0x8b,
    0x26,
    (byte) 0xe9,
    0x52,
    0x7e,
  };
  private static final byte[] VALUE_123 = { 1, 2, 3 };
  private static final byte[] KEY = { 1, 2 };
  // test/Beacon.dfy TestOneBeaconValue uses this base key for the end-to-end vectors.
  private static final byte[] BASE_KEY = { 1, 2, 3, 4, 5 };

  private static StandardBeaconHasher primitive(
    int lengthBits,
    int numberOfPartitions
  ) {
    return StandardBeaconHasher.create(
      "test",
      lengthBits,
      "field",
      false,
      numberOfPartitions
    );
  }

  @Test
  void getHmacMatchesDafnyVector() {
    assertArrayEquals(HMAC_OF_123, StandardBeaconHasher.getHmac(VALUE_123, KEY));
    // Partition byte appended before hashing (Beacon.dfy BeaconBase.hash):
    assertArrayEquals(
      new byte[] { 42, 100, (byte) 242, 20, (byte) 188, 0, 33, 0x1d },
      StandardBeaconHasher.getHmac(new byte[] { 1, 2, 3, 1 }, KEY)
    );
    assertArrayEquals(
      new byte[] {
        53,
        (byte) 151,
        (byte) 144,
        34,
        49,
        19,
        (byte) 169,
        (byte) 0xef,
      },
      StandardBeaconHasher.getHmac(new byte[] { 1, 2, 3, 2 }, KEY)
    );
  }

  @Test
  void basicHashMatchesDafnyVectors() {
    // test/Beacon.dfy: StandardBeacon(.., length 8, .., numberOfPartitions 5).
    StandardBeaconHasher beacon = primitive(8, 5);
    assertEquals("7e", beacon.hash(VALUE_123, KEY, 0));
    assertEquals("1d", beacon.hash(VALUE_123, KEY, 1));
    assertEquals("ef", beacon.hash(VALUE_123, KEY, 2));
  }

  @Test
  void basicHashOfEmptyValue() {
    // test/Beacon.dfy: hash([], key [1,2], partition 0) == "80".
    assertEquals("80", primitive(8, 5).hash(new byte[0], KEY, 0));
  }

  @Test
  void bytesToHexKeepsRightmostBitsAsLowercaseHex() {
    // Byte-aligned lengths render the rightmost length/8 bytes in full (length 8
    // anchored to the Dafny "7e" golden); the others apply the same algorithm to the
    // same real MAC bytes.
    assertEquals("7e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 8));
    assertEquals("527e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 16));
    assertEquals("e9527e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 24));
    assertEquals("26e9527e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 32));
  }

  @Test
  void bytesToHexTruncatesLeadingNibbleForNonByteAlignedLengths() {
    // 26 bits: 7 chars, leading nibble (low nibble of byte 0x26 = 6) truncated to
    // 26 mod 4 = 2 bits -> 6 & 3 = 2.
    assertEquals("2e9527e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 26));
    // 28 bits: 7 chars, leading nibble kept to 4 bits (28 mod 4 == 0) -> 6. Distinct
    // from the 26-bit case, and would differ if the high nibble were used instead.
    assertEquals("6e9527e", StandardBeaconHasher.bytesToHex(HMAC_OF_123, 28));
  }

  @Test
  void partitionIsReducedModuloPartitionCount() {
    StandardBeaconHasher beacon = primitive(8, 5);
    // 7 % 5 == 2, so the beacon value equals partition 2's ("ef").
    assertEquals("ef", beacon.hash(VALUE_123, KEY, 7));
    // 5 % 5 == 0, which encodes nothing, so it equals partition 0's ("7e").
    assertEquals("7e", beacon.hash(VALUE_123, KEY, 5));
  }

  @Test
  void unconstrainedBeaconEncodesPartitionAsIs() {
    // numberOfPartitions 0: no modulo, so partition 1 appends byte [1] directly.
    StandardBeaconHasher beacon = primitive(8, 0);
    assertEquals("7e", beacon.hash(VALUE_123, KEY, 0));
    assertEquals("1d", beacon.hash(VALUE_123, KEY, 1));
  }

  @Test
  void rejectsBeaconLengthOutsideOneToSixtyThree() {
    assertThrows(InvalidConfigurationException.class, () -> primitive(0, 0));
    assertThrows(InvalidConfigurationException.class, () -> primitive(64, 0));
  }

  @Test
  void rejectsPartitionCountOutsideZeroToTwoFiftyFive() {
    assertThrows(InvalidConfigurationException.class, () -> primitive(8, -1));
    assertThrows(InvalidConfigurationException.class, () -> primitive(8, 256));
  }

  @Test
  void rejectsPartitionNumberOutsideZeroToTwoFiftyFour() {
    StandardBeaconHasher beacon = primitive(8, 5);
    assertThrows(InternalException.class, () -> beacon.hash(VALUE_123, KEY, -1));
    assertThrows(InternalException.class, () -> beacon.hash(VALUE_123, KEY, 255));
  }

  @Test
  void getHashOfTopLevelValueMatchesDafnyGolden() {
    // Item layer end-to-end: locate "std4" -> serialize S("abc") -> hash, reproducing
    // the test/Beacon.dfy TestOneBeaconValue std4 golden (len 24, base key [1,2,3,4,5]).
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "std4");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("std4", 24, "std4", false, 0);
    Optional<AttributeValue> result = beacon.getHash(
      Collections.singletonMap("std4", AttributeValue.fromS("abc")),
      key,
      0
    );
    assertEquals(Optional.of(AttributeValue.fromS("0e9064")), result);
  }

  @Test
  void getHashLocatesValueThroughNestedPath() {
    // Same golden value, but the source value sits at "a.b" — proves navigation feeds
    // the located value's bytes to the hash unchanged.
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "std4");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("std4", 24, "a.b", false, 0);
    Map<String, AttributeValue> item = Collections.singletonMap("a",
      AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("abc"))));
    assertEquals(
      Optional.of(AttributeValue.fromS("0e9064")),
      beacon.getHash(item, key, 0)
    );
  }

  @Test
  void getHashOfAbsentFieldIsEmpty() {
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "std4");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("std4", 24, "std4", false, 0);
    assertEquals(Optional.empty(), beacon.getHash(Collections.emptyMap(), key, 0));
  }

  @Test
  void getHashOfSetBeaconizesEachElementInOrder() {
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "setb");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("setb", 32, "s", true, 0);
    // The two elements beacon to distinct 32-bit values, computed via the primitive on
    // each single-element serialization — the set path must reproduce them, in order.
    String first = beacon.hash(
      DynamoDbStructuredConverter.attributeToStructured(AttributeValue.fromS("abc")).value(),
      key,
      0
    );
    String second = beacon.hash(
      DynamoDbStructuredConverter.attributeToStructured(AttributeValue.fromS("xyz")).value(),
      key,
      0
    );
    Optional<AttributeValue> result = beacon.getHash(
      Collections.singletonMap("s", AttributeValue.fromSs(Arrays.asList("abc", "xyz"))),
      key,
      0
    );
    assertEquals(
      Optional.of(AttributeValue.fromSs(Arrays.asList(first, second))),
      result
    );
  }

  @Test
  void getHashOfSetDedupesCollidingBeaconValues() {
    // At length 1 there are only two possible beacon values, so three distinct inputs
    // must collapse to at most two entries — proving the output is deduped (without
    // dedup the result would carry all three).
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "setd");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("setd", 1, "s", true, 0);
    Optional<AttributeValue> result = beacon.getHash(
      Collections.singletonMap("s", AttributeValue.fromSs(Arrays.asList("a", "b", "c"))),
      key,
      0
    );
    assertTrue(result.isPresent());
    assertTrue(result.get().ss().size() < 3);
  }

  @Test
  void getHashOfSetBeaconOverNonSetValueFails() {
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "setb");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("setb", 32, "s", true, 0);
    Map<String, AttributeValue> item = Collections.singletonMap("s",
      AttributeValue.fromS("notaset"));
    assertThrows(InvalidItemException.class, () -> beacon.getHash(item, key, 0));
  }

  // A query value goes through the same checks as an item's value, but a bad one is the
  // request's, not an item's. The set value is accepted first, so a beacon that rejects every
  // query value can't pass.
  @Test
  void aQueryValueTheBeaconCannotUseIsAnUnsupportedRequest() {
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "setb");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("setb", 32, "s", true, 0);
    assertEquals(
      AttributeValue.Type.SS,
      beacon.getBeaconValue(AttributeValue.fromSs(Collections.singletonList("abc")), key, false, 0).type()
    );

    UnsupportedRequestException notASet = assertThrowsExactly(
      UnsupportedRequestException.class,
      () -> beacon.getBeaconValue(AttributeValue.fromBool(true), key, false, 0)
    );
    assertEquals("Beacon setb has style AsSet, but attribute has type BOOL.", notASet.getMessage());
    assertInstanceOf(InvalidItemException.class, notASet.getCause());
    UnsupportedRequestException noMember = assertThrowsExactly(
      UnsupportedRequestException.class,
      () -> primitive(32, 0).getBeaconValue(AttributeValue.builder().build(), key, false, 0)
    );
    assertEquals("Unsupported attribute type: UNKNOWN_TO_SDK_VERSION", noMember.getMessage());
  }

  @Test
  void getHashOfAbsentSetFieldIsEmpty() {
    byte[] key = BeaconKeyDerivation.deriveBeaconKey(BASE_KEY, "setb");
    StandardBeaconHasher beacon = StandardBeaconHasher.create("setb", 32, "s", true, 0);
    assertEquals(Optional.empty(), beacon.getHash(Collections.emptyMap(), key, 0));
  }
}
