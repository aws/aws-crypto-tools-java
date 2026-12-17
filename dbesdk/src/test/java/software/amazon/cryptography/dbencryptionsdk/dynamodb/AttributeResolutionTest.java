// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

// resolveVirtualFields and resolveCompoundBeacons (Dafny ResolveAttributes): the configurations
// and expected values of the first two tests are the CompoundBeacon and VirtualBeacon examples'.
class AttributeResolutionTest {

  private static final String TABLE = "table";

  private static Keyring keyring() {
    return RawAesKeyring.builder()
        .keyNamespace("ns")
        .keyName("name")
        .wrappingKey(new byte[32])
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static BeaconConfig.Builder beacons() {
    return BeaconConfig.builder()
        .keyStore(TestKeyStore.returning(new byte[32]))
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static DynamoDbEncryptionTransforms transforms(
      BeaconConfig beacons, String... encrypted) {
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .schema(
                    ItemEncryptionSchema.builder()
                        .partitionKeyName("pk")
                        .encryptAndSign(encrypted)
                        .build())
                .keyring(keyring())
                .beaconConfig(beacons)
                .build())
        .build();
  }

  private static DynamoDbEncryptionTransforms compoundBeaconExample() {
    StandardBeacon last4 =
        StandardBeacon.builder()
            .name("inspector_id_last4")
            .bitLength(10)
            .style(BeaconStyle.partOnly())
            .build();
    StandardBeacon unit =
        StandardBeacon.builder().name("unit").bitLength(30).style(BeaconStyle.partOnly()).build();
    EncryptedPart last4Part = EncryptedPart.builder().beacon(last4).prefix("L-").build();
    EncryptedPart unitPart = EncryptedPart.builder().beacon(unit).prefix("U-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("last4UnitCompound")
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(last4Part),
                    CompoundBeaconConstructorPart.required(unitPart)))
            .separator('.')
            .build();
    return transforms(
        beacons()
            .encryptedParts(last4Part, unitPart)
            .standardBeacons(last4, unit)
            .compoundBeacons(compound)
            .build(),
        "inspector_id_last4",
        "unit");
  }

  private static DynamoDbEncryptionTransforms virtualBeaconExample() {
    VirtualField field =
        VirtualField.builder()
            .name("stateAndHasTestResult")
            .parts(
                VirtualPart.builder().location("state").build(),
                VirtualPart.builder()
                    .location("hasTestResult")
                    .transformations(VirtualTransform.prefix(1))
                    .build())
            .build();
    StandardBeacon beacon = StandardBeacon.builder().virtualField(field).bitLength(5).build();
    return transforms(
        beacons().virtualFields(field).standardBeacons(beacon).build(), "state", "hasTestResult");
  }

  // A single virtual field "v" whose one part reads attribute "a".
  private static DynamoDbEncryptionTransforms oneVirtualField() {
    VirtualField field =
        VirtualField.builder().name("v").parts(VirtualPart.builder().location("a").build()).build();
    StandardBeacon beacon = StandardBeacon.builder().virtualField(field).bitLength(5).build();
    return transforms(beacons().virtualFields(field).standardBeacons(beacon).build(), "a");
  }

  private static Map<String, AttributeValue> item(String name, AttributeValue value) {
    return TestMaps.mapOf("pk", AttributeValue.fromS("key"), name, value);
  }

  @Test
  void compoundBeaconsArePlaintextPartsJoinedOnTheSeparator() {
    DynamoDbEncryptionTransforms transforms = compoundBeaconExample();
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "inspector_id_last4", AttributeValue.fromS("5678"),
            "unit", AttributeValue.fromS("011899988199"));

    assertEquals(
        Collections.singletonMap("last4UnitCompound", "L-5678.U-011899988199"),
        transforms.resolveCompoundBeacons(TABLE, item));
    assertEquals(Collections.emptyMap(), transforms.resolveVirtualFields(TABLE, item));
  }

  // A boolean source is "true" or "false" (TermLoc.dfy AttrValueToString), so prefix(1) is "t".
  @Test
  void virtualFieldsReadABooleanAsItsText() {
    DynamoDbEncryptionTransforms transforms = virtualBeaconExample();
    Map<String, AttributeValue> withResult =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "state", AttributeValue.fromS("CA"),
            "hasTestResult", AttributeValue.fromBool(true));
    Map<String, AttributeValue> withoutResult =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "state", AttributeValue.fromS("CA"),
            "hasTestResult", AttributeValue.fromBool(false));

    assertEquals(
        Collections.singletonMap("stateAndHasTestResult", "CAt"),
        transforms.resolveVirtualFields(TABLE, withResult));
    assertEquals(
        Collections.singletonMap("stateAndHasTestResult", "CAf"),
        transforms.resolveVirtualFields(TABLE, withoutResult));
    assertEquals(Collections.emptyMap(), transforms.resolveCompoundBeacons(TABLE, withResult));
  }

  // The same conversion feeds the beacon a write stores: a boolean source gets the beacon of its
  // text.
  @Test
  void aBooleanSourceGetsItsBeaconWritten() {
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "state", AttributeValue.fromS("CA"),
            "hasTestResult", AttributeValue.fromBool(true));

    // The same virtual field value from string sources: "CA" + prefix(1) of "true".
    Map<String, AttributeValue> asStrings =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "state", AttributeValue.fromS("CA"),
            "hasTestResult", AttributeValue.fromS("true"));
    DynamoDbEncryptionTransforms transforms = virtualBeaconExample();

    AttributeValue beacon =
        transforms
            .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(item).build())
            .item()
            .get("aws_dbe_b_stateAndHasTestResult");
    AttributeValue fromStrings =
        transforms
            .putItemInputTransform(
                PutItemRequest.builder().tableName(TABLE).item(asStrings).build())
            .item()
            .get("aws_dbe_b_stateAndHasTestResult");

    assertNotNull(beacon);
    assertEquals(fromStrings, beacon);
  }

  // A number is its stored text, not normalized; null is "null".
  @Test
  void numbersAndNullsAreTheirText() {
    DynamoDbEncryptionTransforms transforms = oneVirtualField();

    assertEquals(
        Collections.singletonMap("v", "0012.50"),
        transforms.resolveVirtualFields(TABLE, item("a", AttributeValue.fromN("0012.50"))));
    assertEquals(
        Collections.singletonMap("v", "null"),
        transforms.resolveVirtualFields(TABLE, item("a", AttributeValue.fromNul(true))));
  }

  // Dafny fails the whole ResolveAttributes call, so the compound beacon half fails too.
  @Test
  void aBinarySourceFailsBothHalves() {
    DynamoDbEncryptionTransforms transforms = oneVirtualField();
    Map<String, AttributeValue> item =
        item("a", AttributeValue.fromB(SdkBytes.fromUtf8String("x")));

    assertThrowsExactly(
        InvalidItemException.class, () -> transforms.resolveVirtualFields(TABLE, item));
    assertThrowsExactly(
        InvalidItemException.class, () -> transforms.resolveCompoundBeacons(TABLE, item));
  }

  @Test
  void aListSourceFails() {
    DynamoDbEncryptionTransforms transforms = oneVirtualField();
    Map<String, AttributeValue> item =
        item("a", AttributeValue.fromL(Collections.singletonList(AttributeValue.fromS("x"))));

    assertThrowsExactly(
        InvalidItemException.class, () -> transforms.resolveVirtualFields(TABLE, item));
  }

  // Dafny visits virtual fields and compound beacons in name order, so with several failures
  // the first in name order is reported. This checks the visit order through the key order of
  // the result, which the implementation fills in visit order. Wrong orders it catches: the
  // compound beacons are kept in configuration order, given here in reverse; the virtual fields
  // are kept in a Map.copyOf map, whose iteration starts at a per-JVM random slot and walks
  // either way round. The names "va".."vt" hash to slots 11, 13, 15, 0, 1, 2, 12, 14 of its
  // 16, so no start slot or direction visits them in name order.
  @Test
  void fieldsAndBeaconsAreVisitedInNameOrder() {
    List<String> names = Arrays.asList("t", "r", "h", "g", "f", "e", "c", "a");
    BeaconConfig.Builder config = beacons();
    List<VirtualField> fields = new ArrayList<>();
    List<StandardBeacon> standard = new ArrayList<>();
    List<CompoundBeacon> compound = new ArrayList<>();
    Map<String, AttributeValue> item = new HashMap<>();
    item.put("pk", AttributeValue.fromS("key"));
    for (String name : names) {
      VirtualField field =
          VirtualField.builder()
              .name("v" + name)
              .parts(VirtualPart.builder().location(name).build())
              .build();
      fields.add(field);
      standard.add(StandardBeacon.builder().virtualField(field).bitLength(5).build());
      SignedPart part = SignedPart.builder().name("s" + name).prefix(name + "-").build();
      compound.add(CompoundBeacon.builder().name("c" + name).separator('.').signed(part).build());
      item.put(name, AttributeValue.fromS(name));
      item.put("s" + name, AttributeValue.fromS(name));
    }
    String[] encrypted = names.toArray(new String[0]);
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                DynamoDbTableEncryptionConfig.builder()
                    .tableName(TABLE)
                    .schema(
                        ItemEncryptionSchema.builder()
                            .partitionKeyName("pk")
                            .encryptAndSign(encrypted)
                            .signOnly(names.stream().map(n -> "s" + n).toArray(String[]::new))
                            .build())
                    .keyring(keyring())
                    .beaconConfig(
                        config
                            .virtualFields(fields)
                            .standardBeacons(standard)
                            .compoundBeacons(compound)
                            .build())
                    .build())
            .build();

    assertEquals(
        Arrays.asList("va", "vc", "ve", "vf", "vg", "vh", "vr", "vt"),
        new ArrayList<>(transforms.resolveVirtualFields(TABLE, item).keySet()));
    assertEquals(
        Arrays.asList("ca", "cc", "ce", "cf", "cg", "ch", "cr", "ct"),
        new ArrayList<>(transforms.resolveCompoundBeacons(TABLE, item).keySet()));
  }

  // A number part contributes its stored text, as a virtual field does.
  @Test
  void aNumberPartContributesItsText() {
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "inspector_id_last4", AttributeValue.fromS("5678"),
            "unit", AttributeValue.fromN("12"));

    assertEquals(
        Collections.singletonMap("last4UnitCompound", "L-5678.U-12"),
        compoundBeaconExample().resolveCompoundBeacons(TABLE, item));
  }

  // A part whose beacon reads a virtual field takes the field's value (Virtual.dfy VirtToString).
  // Dafny lets only encrypted parts do this: a signed part must name a SIGN_ONLY attribute.
  @Test
  void aPartOverAVirtualFieldUsesTheFieldsValue() {
    VirtualField flag =
        VirtualField.builder()
            .name("flag")
            .parts(
                VirtualPart.builder()
                    .location("b")
                    .transformations(VirtualTransform.prefix(1))
                    .build())
            .build();
    StandardBeacon flagBeacon =
        StandardBeacon.builder()
            .virtualField(flag)
            .bitLength(8)
            .style(BeaconStyle.partOnly())
            .build();
    EncryptedPart part = EncryptedPart.builder().beacon(flagBeacon).prefix("F-").build();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            beacons()
                .virtualFields(flag)
                .standardBeacons(flagBeacon)
                .compoundBeacons(
                    CompoundBeacon.builder().name("flagged").separator('.').encrypted(part).build())
                .build(),
            "b");

    assertEquals(
        Collections.singletonMap("flagged", "F-t"),
        transforms.resolveCompoundBeacons(TABLE, item("b", AttributeValue.fromBool(true))));
  }

  // The write path reads its sources the same way, so a binary virtual-field source fails a put.
  @Test
  void aBinarySourceFailsAPut() {
    Map<String, AttributeValue> item =
        item("a", AttributeValue.fromB(SdkBytes.fromUtf8String("x")));

    assertThrowsExactly(
        InvalidItemException.class,
        () ->
            oneVirtualField()
                .putItemInputTransform(
                    PutItemRequest.builder().tableName(TABLE).item(item).build()));
  }

  @Test
  void missingSourcesAreLeftOut() {
    DynamoDbEncryptionTransforms compound = compoundBeaconExample();
    DynamoDbEncryptionTransforms virtual = virtualBeaconExample();
    // "unit" is a required part and "hasTestResult" a virtual part, and both are missing.
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "inspector_id_last4", AttributeValue.fromS("5678"),
            "state", AttributeValue.fromS("CA"));

    assertEquals(Collections.emptyMap(), compound.resolveCompoundBeacons(TABLE, item));
    assertEquals(Collections.emptyMap(), virtual.resolveVirtualFields(TABLE, item));
  }

  @Test
  void aPartValueContainingTheSeparatorFails() {
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "inspector_id_last4", AttributeValue.fromS("56.78"),
            "unit", AttributeValue.fromS("011899988199"));

    DynamoDbEncryptionTransforms transforms = compoundBeaconExample();

    assertThrowsExactly(
        InvalidItemException.class, () -> transforms.resolveCompoundBeacons(TABLE, item));
    // One Dafny call computes both maps, so the virtual-field half fails too.
    assertThrowsExactly(
        InvalidItemException.class, () -> transforms.resolveVirtualFields(TABLE, item));
  }

  @Test
  void aTableWithoutBeaconsResolvesNothing() {
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                DynamoDbTableEncryptionConfig.builder()
                    .tableName(TABLE)
                    .schema(
                        ItemEncryptionSchema.builder()
                            .partitionKeyName("pk")
                            .encryptAndSign("a")
                            .build())
                    .keyring(keyring())
                    .build())
            .build();
    Map<String, AttributeValue> item = item("a", AttributeValue.fromS("x"));

    assertEquals(Collections.emptyMap(), transforms.resolveVirtualFields(TABLE, item));
    assertEquals(Collections.emptyMap(), transforms.resolveCompoundBeacons(TABLE, item));
  }

  @Test
  void anUnconfiguredTableResolvesNothing() {
    DynamoDbEncryptionTransforms transforms = oneVirtualField();
    Map<String, AttributeValue> item = item("a", AttributeValue.fromS("x"));

    assertEquals(Collections.emptyMap(), transforms.resolveVirtualFields("other", item));
    assertEquals(Collections.emptyMap(), transforms.resolveCompoundBeacons("other", item));
  }

  @Test
  void nullArgumentsAreRejected() {
    DynamoDbEncryptionTransforms transforms = oneVirtualField();
    Map<String, AttributeValue> item = item("a", AttributeValue.fromS("x"));

    assertThrowsExactly(
        NullPointerException.class, () -> transforms.resolveVirtualFields(null, item));
    assertThrowsExactly(
        NullPointerException.class, () -> transforms.resolveCompoundBeacons(TABLE, null));
  }

  @Test
  void theResultCannotBeChanged() {
    Map<String, String> resolved =
        oneVirtualField().resolveVirtualFields(TABLE, item("a", AttributeValue.fromS("x")));

    assertThrowsExactly(UnsupportedOperationException.class, () -> resolved.put("v", "y"));
    Map<String, AttributeValue> parts =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "inspector_id_last4", AttributeValue.fromS("5678"),
            "unit", AttributeValue.fromS("011899988199"));
    Map<String, String> compound = compoundBeaconExample().resolveCompoundBeacons(TABLE, parts);
    assertThrowsExactly(UnsupportedOperationException.class, () -> compound.put("c", "y"));
  }
}
