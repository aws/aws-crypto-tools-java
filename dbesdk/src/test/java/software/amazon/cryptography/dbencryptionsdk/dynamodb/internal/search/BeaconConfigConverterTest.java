// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconStyle;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructorPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.SignedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualField;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.structuredencryption.CryptoAction;

class BeaconConfigConverterTest {

  private static final byte[] BEACON_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder()
          .partitionKeyName("pk")
          .encryptAndSign("secret", "other_secret", "city")
          .signOnly("signed", "building")
          .doNothing("unsigned")
          .build();

  private static StandardBeacon beacon(String name) {
    return StandardBeacon.builder().name(name).bitLength(16).build();
  }

  private static BeaconConfig.Builder config(StandardBeacon... beacons) {
    return BeaconConfig.builder()
        .standardBeacons(beacons)
        .keyStore(TestKeyStore.returning(BEACON_KEY))
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static DynamoDbTableEncryptionConfig table(BeaconConfig config) {
    return DynamoDbTableEncryptionConfig.builder()
        .tableName("t")
        .schema(SCHEMA)
        .beaconConfig(config)
        .build();
  }

  private static String rejection(BeaconConfig config) {
    return assertThrowsExactly(
            InvalidConfigurationException.class, () -> BeaconConfigConverter.convert(table(config)))
        .getMessage();
  }

  @Test
  void anEncryptedBeaconIsTheHashUnderTheKeyDerivedFromTheKeyStoresBeaconKey() {
    // The key is derived under the beacon's name, which differs from the attribute it covers.
    StandardBeacon named =
        StandardBeacon.builder().name("b").location("secret").bitLength(16).build();
    BeaconConfigConverter.SearchBeacons search =
        BeaconConfigConverter.convert(table(config(named).build())).get();
    Map<String, byte[]> keys =
        ((MaybeKeyMap.Keys) search.keyProvider().getKeyMap(new MaybeKeyId.DontUse())).keys();
    Map<String, AttributeValue> item =
        Collections.singletonMap("secret", AttributeValue.fromS("alpha"));

    Map<String, AttributeValue> beacons =
        search.beaconVersion().generateEncryptedBeacons(item, keys, 0);

    String expected =
        StandardBeaconHasher.create("b", 16, "secret", false, 1)
            .getHash(item, BeaconKeyDerivation.deriveBeaconKey(BEACON_KEY, "b"), 0)
            .get()
            .s();
    assertEquals(Collections.singletonMap("aws_dbe_b_b", AttributeValue.fromS(expected)), beacons);
  }

  @Test
  void aTableWithoutBeaconsHasNone() {
    DynamoDbTableEncryptionConfig table =
        DynamoDbTableEncryptionConfig.builder().tableName("t").schema(SCHEMA).build();

    assertFalse(BeaconConfigConverter.convert(table).isPresent());
    assertSame(SCHEMA, BeaconConfigConverter.itemEncryptionSchema(table));
  }

  @Test
  void aBeaconOnAnUnencryptedAttributeIsRejected() {
    StandardBeacon onSigned =
        StandardBeacon.builder().name("b").location("signed").bitLength(8).build();

    assertEquals(
        "StandardBeacon b not defined on an encrypted field.", rejection(config(onSigned).build()));
  }

  @Test
  void aBeaconNamedLikeASignedAttributeIsRejected() {
    assertTrue(
        rejection(config(beacon("signed")).build()).contains("already an unencrypted attribute"));
  }

  @Test
  void aBeaconWithTheReservedPrefixIsRejected() {
    StandardBeacon reserved =
        StandardBeacon.builder().name("aws_dbe_x").location("secret").bitLength(8).build();

    assertTrue(rejection(config(reserved).build()).contains("begins with the reserved prefix"));
  }

  @Test
  void twoBeaconsOnOneLocationAreRejected() {
    StandardBeacon second =
        StandardBeacon.builder().name("again").location("secret").bitLength(8).build();

    assertTrue(
        rejection(config(beacon("secret"), second).build())
            .contains("is already defined on that location"));
  }

  @Test
  void aPartOnlyBeaconNoCompoundBeaconUsesIsRejected() {
    StandardBeacon partOnly =
        StandardBeacon.builder().name("secret").bitLength(8).style(BeaconStyle.partOnly()).build();

    assertEquals(
        "PartOnly beacon secret MUST be used in a compound beacon.",
        rejection(config(partOnly).build()));
  }

  @Test
  void aSharedBeaconOfAnotherLengthIsRejected() {
    StandardBeacon shared =
        StandardBeacon.builder()
            .name("other_secret")
            .bitLength(8)
            .style(BeaconStyle.shared(beacon("secret")))
            .build();

    assertTrue(
        rejection(config(beacon("secret"), shared).build())
            .contains("has length 8 and secret has length 16"));
  }

  @Test
  void anEncryptedPartWhoseBeaconIsNotListedIsRejected() {
    EncryptedPart part =
        EncryptedPart.builder().beacon(beacon("other_secret")).prefix("O-").build();

    assertTrue(
        rejection(config(beacon("secret")).encryptedParts(part).build())
            .contains("which is not configured"));
  }

  @Test
  void anAsSetBeaconCannotBeAPart() {
    StandardBeacon set =
        StandardBeacon.builder().name("secret").bitLength(16).style(BeaconStyle.asSet()).build();
    EncryptedPart part = EncryptedPart.builder().beacon(set).prefix("S-").build();

    assertTrue(
        rejection(config(set).encryptedParts(part).build()).contains("which is an AsSet beacon"));
  }

  @Test
  void aSignedPartOnAnEncryptedAttributeIsRejected() {
    SignedPart part = SignedPart.builder().name("secret").prefix("S-").build();

    assertEquals(
        "Signed Part secret is built from secret which is not SIGN_ONLY.",
        rejection(config(beacon("secret")).signedParts(part).build()));
  }

  @Test
  void aConstructorNamingAnUnknownPartIsRejected() {
    SignedPart listed = SignedPart.builder().name("signed").prefix("S-").build();
    SignedPart unlisted = SignedPart.builder().name("building").prefix("B-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(listed)
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(listed),
                    CompoundBeaconConstructorPart.required(unlisted)))
            .build();

    assertEquals(
        "Constructor refers to part name building but there is no part by that name.",
        rejection(config(beacon("secret")).compoundBeacons(compound).build()));
  }

  @Test
  void twoConstructorsWithTheSameRequiredPartsAreRejected() {
    SignedPart signed = SignedPart.builder().name("signed").prefix("S-").build();
    SignedPart building = SignedPart.builder().name("building").prefix("B-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(signed, building)
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(signed),
                    CompoundBeaconConstructorPart.optional(building)),
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(signed)))
            .build();

    assertTrue(
        rejection(config(beacon("secret")).compoundBeacons(compound).build())
            .contains("have the same set of required parts : signed"));
  }

  @Test
  void aSharedPartNamedByTwoConstructorsIsADuplicate() {
    EncryptedPart secret = EncryptedPart.builder().beacon(beacon("secret")).prefix("S-").build();
    EncryptedPart other =
        EncryptedPart.builder().beacon(beacon("other_secret")).prefix("O-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(secret)),
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(other),
                    CompoundBeaconConstructorPart.required(secret)))
            .build();

    assertEquals(
        "Duplicate part name secret in Global Parts List.",
        rejection(
            config(beacon("secret"), beacon("other_secret"))
                .encryptedParts(secret, other)
                .compoundBeacons(compound)
                .build()));
  }

  @Test
  void overlappingPrefixesAreRejected() {
    SignedPart signed = SignedPart.builder().name("signed").prefix("S").build();
    SignedPart building = SignedPart.builder().name("building").prefix("S-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder().name("c").separator('.').signed(signed, building).build();

    assertTrue(
        rejection(config(beacon("secret")).compoundBeacons(compound).build()).contains("overlap"));
  }

  @Test
  void aVirtualFieldOverAnUnsignedAttributeIsRejected() {
    VirtualField field =
        VirtualField.builder()
            .name("v")
            .parts(
                VirtualPart.builder().location("secret").build(),
                VirtualPart.builder().location("unsigned").build())
            .build();

    assertEquals(
        "VirtualField v must be defined on signed fields.",
        rejection(config(beacon("secret")).virtualFields(field).build()));
  }

  @Test
  void aSignedBeaconIsAddedToTheItemEncryptorsSchemaAsSignOnly() {
    SignedPart signed = SignedPart.builder().name("signed").prefix("S-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder().name("signedCompound").separator('.').signed(signed).build();

    ItemEncryptionSchema schema =
        BeaconConfigConverter.itemEncryptionSchema(
            table(config(beacon("secret")).compoundBeacons(compound).build()));

    assertEquals(CryptoAction.SIGN_ONLY, schema.attributeActionsOnEncrypt().get("signedCompound"));
    assertEquals(
        SCHEMA.attributeActionsOnEncrypt().size() + 1, schema.attributeActionsOnEncrypt().size());
  }

  @Test
  void aCompoundBeaconWithASharedEncryptedPartIsNotSigned() {
    EncryptedPart secret = EncryptedPart.builder().beacon(beacon("secret")).prefix("S-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("encryptedCompound")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(secret)))
            .build();

    ItemEncryptionSchema schema =
        BeaconConfigConverter.itemEncryptionSchema(
            table(
                config(beacon("secret")).encryptedParts(secret).compoundBeacons(compound).build()));

    assertEquals(SCHEMA.attributeActionsOnEncrypt(), schema.attributeActionsOnEncrypt());
  }

  @Test
  void aSignedBeaconNamedLikeAnyAttributeIsRejected() {
    SignedPart signed = SignedPart.builder().name("signed").prefix("S-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder().name("secret").separator('.').signed(signed).build();

    assertTrue(
        rejection(config(beacon("other_secret")).compoundBeacons(compound).build())
            .contains("a fully signed beacon cannot have the same name as an existing attribute"));
  }

  // BeaconConfig.build() leaves a part name listed twice to these checks.
  @Test
  void anOwnPartNamedLikeASharedPartIsRejected() {
    SignedPart shared = SignedPart.builder().name("signed").prefix("G-").build();
    SignedPart own = SignedPart.builder().name("signed").prefix("S-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(own)
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(shared)))
            .build();

    assertEquals(
        "Compound beacon c defines signed part signed which is already defined as a global part.",
        rejection(config(beacon("secret")).signedParts(shared).compoundBeacons(compound).build()));
  }

  @Test
  void aSharedSignedAndASharedEncryptedPartOfOneNameAreRejected() {
    SignedPart signed = SignedPart.builder().name("secret").prefix("H-").location("signed").build();
    EncryptedPart encrypted = EncryptedPart.builder().beacon(beacon("secret")).prefix("G-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(encrypted)))
            .build();

    assertEquals(
        "Duplicate part name(s) secret between Global Signed Parts List and Global Encrypted Parts List.",
        rejection(
            config(beacon("secret"))
                .signedParts(signed)
                .encryptedParts(encrypted)
                .compoundBeacons(compound)
                .build()));
  }

  // BeaconConfig leaves a field listed twice to conversion, so its message says what is wrong.
  @Test
  void aBeaconOverAFieldListedTwiceIsRejected() {
    VirtualField field =
        VirtualField.builder()
            .name("v")
            .parts(VirtualPart.builder().location("signed").build())
            .build();
    VirtualField again =
        VirtualField.builder()
            .name("v")
            .parts(VirtualPart.builder().location("building").build())
            .build();
    StandardBeacon overField = StandardBeacon.builder().virtualField(field).bitLength(16).build();

    assertEquals(
        "Duplicate VirtualField name : v",
        rejection(config(beacon("secret"), overField).virtualFields(field, again).build()));
  }

  // BeaconConfig doesn't match a beacon passed under a name listed twice, so this message is the
  // one
  // the caller gets.
  @Test
  void aStandardBeaconNameListedTwiceIsRejected() {
    StandardBeacon again = StandardBeacon.builder().name("secret").bitLength(8).build();
    StandardBeacon shared =
        StandardBeacon.builder()
            .name("other_secret")
            .bitLength(16)
            .style(BeaconStyle.shared(again))
            .build();

    assertEquals(
        "Duplicate StandardBeacon name : secret",
        rejection(config(beacon("secret"), again, shared).build()));
  }

  // BeaconConfig doesn't match a constructor part against the beacon's own encrypted part whose
  // beacon isn't listed, so this message is the one the caller gets.
  @Test
  void aConstructorNamingAnOwnEncryptedPartWithAnUnlistedBeaconIsRejectedForTheBeacon() {
    EncryptedPart own = EncryptedPart.builder().beacon(beacon("other_secret")).prefix("O-").build();
    EncryptedPart passed =
        EncryptedPart.builder().beacon(beacon("other_secret")).prefix("R-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .encrypted(own)
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(passed)))
            .build();

    assertEquals(
        "Compound beacon c refers to standard beacon other_secret which is not configured."
            + " List the beacon in BeaconConfig.standardBeacons too.",
        rejection(config(beacon("secret")).compoundBeacons(compound).build()));
  }

  // Conversion doesn't compare a beacon's own signed and own encrypted part names, so BeaconConfig
  // matches a constructor naming both against the signed part, which conversion uses.
  @Test
  void anOwnSignedAndAnOwnEncryptedPartOfOneNameAreAccepted() {
    SignedPart signed = SignedPart.builder().name("secret").prefix("S-").location("signed").build();
    EncryptedPart encrypted = EncryptedPart.builder().beacon(beacon("secret")).prefix("E-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(signed)
            .encrypted(encrypted)
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(signed)))
            .build();

    BeaconConfigConverter.SearchBeacons converted =
        BeaconConfigConverter.convert(
                table(config(beacon("secret")).compoundBeacons(compound).build()))
            .get();
    Beacon.Compound c = (Beacon.Compound) converted.beaconVersion().getBeacon("c");
    Map<String, AttributeValue> item =
        TestMaps.mapOf("signed", AttributeValue.fromS("x"), "secret", AttributeValue.fromS("y"));

    // Keyless, a part contributes prefix + plaintext: the signed part's "S-x", not the encrypted
    // part's "E-y".
    assertEquals(Optional.of("S-x"), c.beacon().getValue(item, Collections.emptyMap(), null, 0));
  }

  // GetPartitionCount (ConfigToInfo.dfy 612-627): a beacon's own count must be below the maximum,
  // which is 1 when unset, so no count fits without a maximum.
  @Test
  void aBeaconsNumberOfPartitionsMustBeBelowTheMaximum() {
    StandardBeacon two =
        StandardBeacon.builder().name("secret").bitLength(16).numberOfPartitions(2).build();
    StandardBeacon one =
        StandardBeacon.builder().name("secret").bitLength(16).numberOfPartitions(1).build();

    assertEquals(
        "Constrained numberOfPartitions for secret is 2 but it must be less than the maximumNumberOfPartitions 2",
        rejection(config(two).maximumNumberOfPartitions(2).build()));
    assertEquals(
        "Constrained numberOfPartitions for secret is 1 but it must be less than the maximumNumberOfPartitions 1",
        rejection(config(one).build()));
    StandardBeacon three =
        StandardBeacon.builder().name("secret").bitLength(16).numberOfPartitions(3).build();
    assertTrue(
        rejection(config(three).maximumNumberOfPartitions(2).build())
            .startsWith("Constrained numberOfPartitions"));
    // The example's configuration: one partition per beacon under a maximum of 2.
    assertTrue(
        BeaconConfigConverter.convert(table(config(one).maximumNumberOfPartitions(2).build()))
            .isPresent());
  }

  // Written as partition 5, a beacon with N partitions hashes as partition 5 % N (Beacon.dfy
  // 151-160):
  // its own count, else the default, else the maximum. 5 % 2, 5 % 3 and 5 % 7 differ from each
  // other
  // and from 0, the partition that appends nothing.
  @Test
  void eachBeaconHashesWithItsOwnCountElseTheDefaultElseTheMaximum() {
    StandardBeacon ownCount =
        StandardBeacon.builder().name("city").bitLength(16).numberOfPartitions(2).build();
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "secret", AttributeValue.fromS("alpha"), "city", AttributeValue.fromS("beta"));

    Map<String, AttributeValue> withDefault =
        encryptedBeacons(
            config(beacon("secret"), ownCount)
                .maximumNumberOfPartitions(7)
                .defaultNumberOfPartitions(3)
                .build(),
            item);
    Map<String, AttributeValue> withoutDefault =
        encryptedBeacons(
            config(beacon("secret"), ownCount).maximumNumberOfPartitions(7).build(), item);

    assertEquals(hash("secret", 3, item), withDefault.get("aws_dbe_b_secret"));
    assertEquals(hash("secret", 7, item), withoutDefault.get("aws_dbe_b_secret"));
    assertEquals(hash("city", 2, item), withDefault.get("aws_dbe_b_city"));
    assertNotEquals(hash("city", 1, item), hash("city", 2, item));
    assertNotEquals(hash("secret", 7, item), hash("secret", 3, item));
  }

  private static Map<String, AttributeValue> encryptedBeacons(
      BeaconConfig config, Map<String, AttributeValue> item) {
    BeaconConfigConverter.SearchBeacons search = BeaconConfigConverter.convert(table(config)).get();
    Map<String, byte[]> keys =
        ((MaybeKeyMap.Keys) search.keyProvider().getKeyMap(new MaybeKeyId.DontUse())).keys();
    return search.beaconVersion().generateEncryptedBeacons(item, keys, 5);
  }

  private static AttributeValue hash(
      String name, int numberOfPartitions, Map<String, AttributeValue> item) {
    return StandardBeaconHasher.create(name, 16, name, false, numberOfPartitions)
        .getHash(item, BeaconKeyDerivation.deriveBeaconKey(BEACON_KEY, name), 5)
        .get();
  }
}
