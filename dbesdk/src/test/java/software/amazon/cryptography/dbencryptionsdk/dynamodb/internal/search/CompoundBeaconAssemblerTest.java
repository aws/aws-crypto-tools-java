// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;

class CompoundBeaconAssemblerTest {

  private static BeaconPart.Signed signed(String prefix, String name) {
    return new BeaconPart.Signed(prefix, name, TerminalLocation.make(name));
  }

  @Test
  void nakedValueJoinsSignedPartsOnSplit() {
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(signed("P_", "p"), signed("S_", "s")),
            Collections.emptyList());
    Map<String, AttributeValue> item =
        TestMaps.mapOf("p", AttributeValue.fromS("x"), "s", AttributeValue.fromS("y"));
    assertEquals(Optional.of("P_x.S_y"), cb.getValue(item, Collections.emptyMap(), null, 0));
  }

  @Test
  void encryptedPartHashesValueUnderItsKey() {
    StandardBeaconHasher beacon = StandardBeaconHasher.create("e", 16, "e", false, 0);
    BeaconPart.Encrypted enc = new BeaconPart.Encrypted("E_", beacon);
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb", '.', Collections.singletonList(enc), Collections.emptyList());
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 9);
    Map<String, AttributeValue> item = Collections.singletonMap("e", AttributeValue.fromS("val"));

    Optional<String> value =
        cb.getValue(item, Collections.emptyMap(), Collections.singletonMap("e", key), 0);

    String expectedHash = beacon.hash("val".getBytes(StandardCharsets.UTF_8), key, 0);
    assertEquals(Optional.of("E_" + expectedHash), value);
  }

  @Test
  void requiredAbsentPartFallsToNextConstructor() {
    BeaconPart p = signed("P_", "p");
    BeaconPart s = signed("S_", "s");
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(p, s),
            Arrays.asList(
                Arrays.asList(
                    new CompoundBeaconAssembler.ConstructorPart(p, true),
                    new CompoundBeaconAssembler.ConstructorPart(s, true)),
                Collections.singletonList(new CompoundBeaconAssembler.ConstructorPart(p, true))));
    Map<String, AttributeValue> item = Collections.singletonMap("p", AttributeValue.fromS("x"));
    assertEquals(Optional.of("P_x"), cb.getValue(item, Collections.emptyMap(), null, 0));
  }

  @Test
  void optionalAbsentPartIsSkipped() {
    BeaconPart p = signed("P_", "p");
    BeaconPart s = signed("S_", "s");
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(p, s),
            Collections.singletonList(
                Arrays.asList(
                    new CompoundBeaconAssembler.ConstructorPart(p, true),
                    new CompoundBeaconAssembler.ConstructorPart(s, false))));
    Map<String, AttributeValue> item = Collections.singletonMap("p", AttributeValue.fromS("x"));
    assertEquals(Optional.of("P_x"), cb.getValue(item, Collections.emptyMap(), null, 0));
  }

  @Test
  void valueContainingSplitCharacterFails() {
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb", '.', Collections.singletonList(signed("P_", "p")), Collections.emptyList());
    Map<String, AttributeValue> item =
        Collections.singletonMap("p", AttributeValue.fromS("has.dot"));
    assertThrows(
        InvalidItemException.class, () -> cb.getValue(item, Collections.emptyMap(), null, 0));
  }

  @Test
  void overlappingPrefixesFailAtConstruction() {
    BeaconPart a = signed("P_", "a");
    BeaconPart b = signed("P_X", "b");
    assertThrows(
        InvalidConfigurationException.class,
        () ->
            CompoundBeaconAssembler.create(
                "cb", '.', Arrays.asList(a, b), Collections.emptyList()));
  }

  @Test
  void queryEqualityBeaconMatchesWrittenValue() {
    StandardBeaconHasher beacon = StandardBeaconHasher.create("e", 16, "e", false, 0);
    BeaconPart s = signed("S_", "s");
    BeaconPart.Encrypted enc = new BeaconPart.Encrypted("E_", beacon);
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create("cb", '.', Arrays.asList(s, enc), Collections.emptyList());
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 9);
    Map<String, byte[]> keys = Collections.singletonMap("e", key);

    String written =
        cb.getValue(
                TestMaps.mapOf("s", AttributeValue.fromS("foo"), "e", AttributeValue.fromS("bar")),
                Collections.emptyMap(),
                keys,
                0)
            .get();
    AttributeValue queried =
        cb.getBeaconValue(AttributeValue.fromS("S_foo.E_bar"), new MaybeKeyMap.Keys(keys), true, 0);

    assertEquals(written, queried.s());
  }

  @Test
  void beginsWithQueryKeepsBarePrefixRaw() {
    StandardBeaconHasher beacon = StandardBeaconHasher.create("e", 16, "e", false, 0);
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(signed("S_", "s"), new BeaconPart.Encrypted("E_", beacon)),
            Collections.emptyList());
    byte[] key = new byte[32];
    Map<String, byte[]> keys = Collections.singletonMap("e", key);

    AttributeValue queried =
        cb.getBeaconValue(AttributeValue.fromS("S_foo.E_"), new MaybeKeyMap.Keys(keys), false, 0);

    assertEquals("S_foo.E_", queried.s());
  }

  @Test
  void findPartFailsWhenNoPrefixMatches() {
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb", '.', Collections.singletonList(signed("S_", "s")), Collections.emptyList());
    assertThrows(UnsupportedRequestException.class, () -> cb.findPart("Z_x"));
  }

  @Test
  void getFieldsFlattensPartsExpandingVirtualFields() {
    VirtualFieldEvaluator vf =
        VirtualFieldEvaluator.create(
            "v",
            Arrays.asList(
                new VirtualFieldEvaluator.Part(TerminalLocation.make("x"), Collections.emptyList()),
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("y"), Collections.emptyList())));
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(signed("A_", "a"), signed("V_", "v")),
            Collections.emptyList());

    assertEquals(Arrays.asList("a", "x", "y"), cb.getFields(Collections.singletonMap("v", vf)));
  }

  @Test
  void keyIdFromValueStripsPrefixOfTheSignedKeyPart() {
    StandardBeaconHasher beacon = StandardBeaconHasher.create("e", 16, "e", false, 0);
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(signed("K_", "tenant"), new BeaconPart.Encrypted("E_", beacon)),
            Collections.emptyList());

    assertEquals(Optional.of("tenant1"), cb.keyIdFromValue("tenant", "K_tenant1.E_foo"));
  }

  @Test
  void keyIdFromValueEmptyWhenNoPartReadsTheField() {
    CompoundBeaconAssembler cb =
        CompoundBeaconAssembler.create(
            "cb",
            '.',
            Arrays.asList(signed("K_", "tenant"), signed("S_", "s")),
            Collections.emptyList());

    assertEquals(Optional.empty(), cb.keyIdFromValue("missing", "K_tenant1.S_foo"));
  }
}
