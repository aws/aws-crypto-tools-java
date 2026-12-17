// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryResponse;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionResponse;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoRequest;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoResponse;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * {@code equals}, {@code hashCode}, {@code toBuilder} and {@code toString} on the public model
 * classes.
 */
class ModelValueMethodsTest {

  private static final String SECRET = "secret-key-material";

  // Every component is one of these. Each prints SECRET, claims to equal every other instance of
  // its class and returns a new hashCode on each call, so a configuration that delegated toString,
  // equals or hashCode to its component would print the secret, call two components equal, or
  // change its own hashCode.
  private static final SecretPrintingComponent KEYRING = new SecretPrintingComponent();
  private static final SecretPrintingComponent OTHER_KEYRING = new SecretPrintingComponent();
  private static final SecretPrintingComponent CMM = new SecretPrintingComponent();
  private static final SecretPrintingComponent OTHER_CMM = new SecretPrintingComponent();
  private static final SecretPrintingComponent CACHE = new SecretPrintingComponent();
  private static final SecretPrintingComponent OTHER_CACHE = new SecretPrintingComponent();
  private static final KeyStore KEY_STORE = new SecretPrintingKeyStore();
  private static final KeyStore OTHER_KEY_STORE = new SecretPrintingKeyStore();

  /**
   * Two objects built separately from the same calls, or from calls that configure the same values.
   */
  private static final class EqualCase {
    private final String label;
    private final Supplier<Object> first;
    private final Supplier<Object> second;

    private EqualCase(String label, Supplier<Object> first, Supplier<Object> second) {
      this.label = label;
      this.first = first;
      this.second = second;
    }

    public String label() {
      return label;
    }

    public Supplier<Object> first() {
      return first;
    }

    public Supplier<Object> second() {
      return second;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof EqualCase)) {
        return false;
      }
      EqualCase that = (EqualCase) other;
      return Objects.equals(label, that.label)
          && Objects.equals(first, that.first)
          && Objects.equals(second, that.second);
    }

    @Override
    public int hashCode() {
      return Objects.hash(label, first, second);
    }

    @Override
    public String toString() {
      return "EqualCase[label=" + label + ", first=" + first + ", second=" + second + "]";
    }
  }

  /**
   * The fixture, and the fixture with one setting changed. {@code printsAlike} when the change is a
   * component swapped for another instance of its class, which prints only its class name.
   */
  private static final class UnequalCase {
    private final String label;
    private final Supplier<Object> fixture;
    private final Supplier<Object> changed;
    private final boolean printsAlike;

    private UnequalCase(
        String label, Supplier<Object> fixture, Supplier<Object> changed, boolean printsAlike) {
      this.label = label;
      this.fixture = fixture;
      this.changed = changed;
      this.printsAlike = printsAlike;
    }

    public String label() {
      return label;
    }

    public Supplier<Object> fixture() {
      return fixture;
    }

    public Supplier<Object> changed() {
      return changed;
    }

    public boolean printsAlike() {
      return printsAlike;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof UnequalCase)) {
        return false;
      }
      UnequalCase that = (UnequalCase) other;
      return Objects.equals(label, that.label)
          && Objects.equals(fixture, that.fixture)
          && Objects.equals(changed, that.changed)
          && printsAlike == that.printsAlike;
    }

    @Override
    public int hashCode() {
      return Objects.hash(label, fixture, changed, printsAlike);
    }

    @Override
    public String toString() {
      return "UnequalCase[label="
          + label
          + ", fixture="
          + fixture
          + ", changed="
          + changed
          + ", printsAlike="
          + printsAlike
          + "]";
    }
  }

  private static StandardBeacon.Builder beacon() {
    return StandardBeacon.builder()
        .name("b")
        .bitLength(8)
        .location("loc")
        .style(BeaconStyle.asSet());
  }

  private static StandardBeacon plainBeacon(String name) {
    return StandardBeacon.builder().name(name).bitLength(8).build();
  }

  private static SignedPart.Builder signedPart() {
    return SignedPart.builder().name("s").prefix("S-").location("a.b");
  }

  private static EncryptedPart.Builder encryptedPart() {
    return EncryptedPart.builder().beacon(plainBeacon("e")).prefix("E-");
  }

  private static CompoundBeaconConstructor constructor() {
    return CompoundBeaconConstructor.of(
        CompoundBeaconConstructorPart.required(signedPart().build()),
        CompoundBeaconConstructorPart.optional(encryptedPart().build()));
  }

  private static CompoundBeaconConstructor otherConstructor() {
    return CompoundBeaconConstructor.of(
        CompoundBeaconConstructorPart.required(signedPart().name("t").build()));
  }

  private static CompoundBeacon.Builder compoundBeacon() {
    return CompoundBeacon.builder()
        .name("c")
        .separator('.')
        .encrypted(encryptedPart().build())
        .signed(signedPart().build())
        .constructors(constructor());
  }

  private static VirtualPart.Builder virtualPart() {
    return VirtualPart.builder().location("a").transformations(VirtualTransform.upper());
  }

  private static VirtualField.Builder virtualField() {
    return VirtualField.builder().name("v").parts(virtualPart().build());
  }

  private static BeaconKeySource.Builder keySource() {
    return BeaconKeySource.singleBeaconKey("k")
        .cacheTtl(Duration.ofSeconds(60))
        .cache(CACHE)
        .partitionId("p");
  }

  private static BeaconConfig.Builder beaconConfig() {
    return BeaconConfig.builder()
        .standardBeacons(beacon().build())
        .compoundBeacons(compoundBeacon().build())
        .virtualFields(virtualField().build())
        .encryptedParts(encryptedPart().prefix("G-").build())
        .signedParts(signedPart().name("g").build())
        .keyStore(KEY_STORE)
        .keySource(keySource().build());
  }

  private static ItemEncryptionSchema.Builder schema() {
    return ItemEncryptionSchema.builder()
        .partitionKeyName("pk")
        .sortKeyName("sk")
        .encryptAndSign("e")
        .signOnly("s")
        .signAndIncludeInEncryptionContext("c")
        .doNothing("d")
        .doNothingPrefix("u_")
        .signAndIncludePrimaryKeysInEncryptionContext(true);
  }

  private static DynamoDbTableEncryptionConfig.Builder table() {
    return DynamoDbTableEncryptionConfig.builder()
        .tableName("t")
        .logicalTableName("l")
        .schema(schema().build())
        .keyring(KEYRING)
        .algorithmSuite(DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384)
        .plaintextOverride(PlaintextOverride.FORBID_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
        .beaconConfig(beaconConfig().build());
  }

  private static List<EqualCase> equalCases() {
    return Arrays.asList(
        same("StandardBeacon", () -> beacon().build()),
        same("StandardBeacon location defaulted", () -> plainBeacon("b")),
        new EqualCase(
            "StandardBeacon location defaulted vs set to the name",
            () -> plainBeacon("b"),
            () -> StandardBeacon.builder().name("b").bitLength(8).location("b").build()),
        new EqualCase(
            "StandardBeacon from a virtual field vs named after it",
            () ->
                StandardBeacon.builder().virtualField(virtualField().build()).bitLength(8).build(),
            () -> plainBeacon("v")),
        same("BeaconStyle asSet", BeaconStyle::asSet),
        same("BeaconStyle partOnly", BeaconStyle::partOnly),
        same("BeaconStyle shared", () -> BeaconStyle.shared(plainBeacon("x"))),
        same("BeaconStyle sharedSet", () -> BeaconStyle.sharedSet(plainBeacon("x"))),
        same("EncryptedPart", () -> encryptedPart().build()),
        same("SignedPart", () -> signedPart().build()),
        same("SignedPart without location", () -> signedPart().location(null).build()),
        same(
            "CompoundBeaconConstructorPart",
            () -> CompoundBeaconConstructorPart.required(signedPart().build())),
        same(
            "CompoundBeaconConstructorPart encrypted",
            () -> CompoundBeaconConstructorPart.optional(encryptedPart().build())),
        new EqualCase(
            "BeaconStyle shared, beacon location defaulted vs set to the name",
            () -> BeaconStyle.shared(plainBeacon("x")),
            () ->
                BeaconStyle.shared(
                    StandardBeacon.builder().name("x").bitLength(8).location("x").build())),
        same("CompoundBeaconConstructor", ModelValueMethodsTest::constructor),
        same("CompoundBeacon", () -> compoundBeacon().build()),
        same(
            "CompoundBeacon with only a name and separator",
            () -> CompoundBeacon.builder().name("c").separator('.').build()),
        same("VirtualPart", () -> virtualPart().build()),
        same(
            "VirtualPart without transformations",
            () -> VirtualPart.builder().location("a").build()),
        same("VirtualField", () -> virtualField().build()),
        same("BeaconKeySource", () -> keySource().build()),
        same(
            "BeaconKeySource without cache or partition",
            () -> keySource().cache(null).partitionId(null).build()),
        same("BeaconConfig", () -> beaconConfig().build()),
        same(
            "BeaconConfig with only the required fields",
            () ->
                BeaconConfig.builder()
                    .standardBeacons(beacon().build())
                    .keyStore(KEY_STORE)
                    .keySource(keySource().build())
                    .build()),
        same("ItemEncryptionSchema", () -> schema().build()),
        new EqualCase(
            "ItemEncryptionSchema key actions by default vs listed",
            () -> ItemEncryptionSchema.builder().partitionKeyName("pk").sortKeyName("sk").build(),
            () ->
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .sortKeyName("sk")
                    .signOnly("pk", "sk")
                    .build()),
        new EqualCase(
            "ItemEncryptionSchema key actions from the flag vs listed",
            () -> schema().build(),
            () ->
                schema()
                    .signAndIncludePrimaryKeysInEncryptionContext(false)
                    .signAndIncludeInEncryptionContext("pk", "sk")
                    .build()),
        new EqualCase(
            "ItemEncryptionSchema actions configured in another order",
            () ->
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .encryptAndSign("a")
                    .signOnly("b")
                    .build(),
            () ->
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .signOnly("b")
                    .encryptAndSign("a")
                    .build()),
        same("DynamoDbTableEncryptionConfig", () -> table().build()),
        same(
            "DynamoDbTableEncryptionConfig with a CMM",
            () -> table().keyring(null).cmm(CMM).build()),
        same(
            "DynamoDbTableEncryptionConfig logical name defaulted",
            () -> table().logicalTableName(null).build()),
        new EqualCase(
            "DynamoDbTableEncryptionConfig logical name defaulted vs set to the table name",
            () -> table().logicalTableName(null).build(),
            () -> table().logicalTableName("t").build()));
  }

  private static EqualCase same(String label, Supplier<Object> build) {
    return new EqualCase(label, build, build);
  }

  private static List<UnequalCase> unequalCases() {
    return Arrays.asList(
        differs("StandardBeacon name", () -> beacon().build(), () -> beacon().name("c").build()),
        differs(
            "StandardBeacon bitLength",
            () -> beacon().build(),
            () -> beacon().bitLength(9).build()),
        differs(
            "StandardBeacon location",
            () -> beacon().build(),
            () -> beacon().location("other").build()),
        differs(
            "StandardBeacon style",
            () -> beacon().build(),
            () -> beacon().style(BeaconStyle.partOnly()).build()),
        differs(
            "StandardBeacon style unset",
            () -> beacon().build(),
            () -> beacon().style(null).build()),
        differs(
            "StandardBeacon location defaulted vs set to another path",
            () -> plainBeacon("b"),
            () -> StandardBeacon.builder().name("b").bitLength(8).location("c").build()),
        differs("BeaconStyle asSet vs partOnly", BeaconStyle::asSet, BeaconStyle::partOnly),
        differs(
            "BeaconStyle asSet vs sharedSet",
            BeaconStyle::asSet,
            () -> BeaconStyle.sharedSet(plainBeacon("x"))),
        differs(
            "BeaconStyle shared vs sharedSet",
            () -> BeaconStyle.shared(plainBeacon("x")),
            () -> BeaconStyle.sharedSet(plainBeacon("x"))),
        differs(
            "BeaconStyle shared beacon",
            () -> BeaconStyle.shared(plainBeacon("x")),
            () -> BeaconStyle.shared(plainBeacon("y"))),
        differs(
            "BeaconStyle shared beacon of the same name, another setting",
            () -> BeaconStyle.shared(plainBeacon("x")),
            () -> BeaconStyle.shared(StandardBeacon.builder().name("x").bitLength(9).build())),
        differs(
            "EncryptedPart beacon",
            () -> encryptedPart().build(),
            () -> encryptedPart().beacon(plainBeacon("f")).build()),
        differs(
            "EncryptedPart prefix",
            () -> encryptedPart().build(),
            () -> encryptedPart().prefix("F-").build()),
        differs(
            "SignedPart name", () -> signedPart().build(), () -> signedPart().name("t").build()),
        differs(
            "SignedPart prefix",
            () -> signedPart().build(),
            () -> signedPart().prefix("T-").build()),
        differs(
            "SignedPart location",
            () -> signedPart().build(),
            () -> signedPart().location("a.c").build()),
        differs(
            "SignedPart location unset",
            () -> signedPart().build(),
            () -> signedPart().location(null).build()),
        differs(
            "CompoundBeaconConstructorPart required",
            () -> CompoundBeaconConstructorPart.required(signedPart().build()),
            () -> CompoundBeaconConstructorPart.optional(signedPart().build())),
        differs(
            "CompoundBeaconConstructorPart part",
            () -> CompoundBeaconConstructorPart.required(signedPart().build()),
            () -> CompoundBeaconConstructorPart.required(signedPart().name("t").build())),
        differs(
            "CompoundBeaconConstructorPart part of the same name, another setting",
            () -> CompoundBeaconConstructorPart.required(signedPart().build()),
            () -> CompoundBeaconConstructorPart.required(signedPart().prefix("T-").build())),
        differs(
            "CompoundBeaconConstructorPart encrypted part of the same name, another setting",
            () -> CompoundBeaconConstructorPart.required(encryptedPart().build()),
            () -> CompoundBeaconConstructorPart.required(encryptedPart().prefix("F-").build())),
        differs(
            "CompoundBeaconConstructorPart signed vs encrypted part of the same name",
            () -> CompoundBeaconConstructorPart.required(signedPart().name("e").build()),
            () -> CompoundBeaconConstructorPart.required(encryptedPart().build())),
        differs(
            "CompoundBeaconConstructor part order",
            ModelValueMethodsTest::constructor,
            () ->
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.optional(encryptedPart().build()),
                    CompoundBeaconConstructorPart.required(signedPart().build()))),
        differs(
            "CompoundBeaconConstructor part count",
            ModelValueMethodsTest::constructor,
            () ->
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(signedPart().build()))),
        differs(
            "CompoundBeacon encrypted order",
            () ->
                compoundBeacon()
                    .encrypted(encryptedPart().build(), encryptedPart().prefix("F-").build())
                    .build(),
            () ->
                compoundBeacon()
                    .encrypted(encryptedPart().prefix("F-").build(), encryptedPart().build())
                    .build()),
        differs(
            "CompoundBeacon signed order",
            () ->
                compoundBeacon()
                    .signed(signedPart().build(), signedPart().name("t").build())
                    .build(),
            () ->
                compoundBeacon()
                    .signed(signedPart().name("t").build(), signedPart().build())
                    .build()),
        differs(
            "CompoundBeacon constructors order",
            () -> compoundBeacon().constructors(constructor(), otherConstructor()).build(),
            () -> compoundBeacon().constructors(otherConstructor(), constructor()).build()),
        differs(
            "CompoundBeacon name",
            () -> compoundBeacon().build(),
            () -> compoundBeacon().name("d").build()),
        differs(
            "CompoundBeacon separator",
            () -> compoundBeacon().build(),
            () -> compoundBeacon().separator('|').build()),
        differs(
            "CompoundBeacon encrypted",
            () -> compoundBeacon().build(),
            () -> compoundBeacon().encrypted(encryptedPart().prefix("F-").build()).build()),
        differs(
            "CompoundBeacon signed",
            () -> compoundBeacon().build(),
            () -> compoundBeacon().signed(signedPart().prefix("T-").build()).build()),
        differs(
            "CompoundBeacon constructors",
            () -> compoundBeacon().build(),
            () ->
                compoundBeacon()
                    .constructors(
                        CompoundBeaconConstructor.of(
                            CompoundBeaconConstructorPart.required(signedPart().build())))
                    .build()),
        differs(
            "VirtualPart location",
            () -> virtualPart().build(),
            () -> virtualPart().location("b").build()),
        differs(
            "VirtualPart transformations",
            () -> virtualPart().build(),
            () -> virtualPart().transformations(VirtualTransform.lower()).build()),
        differs(
            "VirtualPart transformations order",
            () ->
                virtualPart()
                    .transformations(VirtualTransform.upper(), VirtualTransform.lower())
                    .build(),
            () ->
                virtualPart()
                    .transformations(VirtualTransform.lower(), VirtualTransform.upper())
                    .build()),
        differs(
            "VirtualPart transformations unset",
            () -> virtualPart().build(),
            () -> VirtualPart.builder().location("a").build()),
        differs(
            "VirtualField part order",
            () ->
                VirtualField.builder()
                    .name("v")
                    .parts(virtualPart().build(), virtualPart().location("b").build())
                    .build(),
            () ->
                VirtualField.builder()
                    .name("v")
                    .parts(virtualPart().location("b").build(), virtualPart().build())
                    .build()),
        differs(
            "VirtualField name",
            () -> virtualField().build(),
            () -> virtualField().name("w").build()),
        differs(
            "VirtualField parts",
            () -> virtualField().build(),
            () -> virtualField().parts(virtualPart().location("b").build()).build()),
        differs(
            "BeaconKeySource beaconKeyId",
            () -> keySource().build(),
            () ->
                BeaconKeySource.singleBeaconKey("j")
                    .cacheTtl(Duration.ofSeconds(60))
                    .cache(CACHE)
                    .partitionId("p")
                    .build()),
        differs(
            "BeaconKeySource cacheTtl",
            () -> keySource().build(),
            () -> keySource().cacheTtl(Duration.ofSeconds(61)).build()),
        differsByIdentity(
            "BeaconKeySource cache, another instance",
            () -> keySource().build(),
            () -> keySource().cache(OTHER_CACHE).build()),
        differs(
            "BeaconKeySource cache unset",
            () -> keySource().build(),
            () -> keySource().cache(null).build()),
        differs(
            "BeaconKeySource partitionId",
            () -> keySource().build(),
            () -> keySource().partitionId("q").build()),
        differs(
            "BeaconKeySource partitionId unset",
            () -> keySource().build(),
            () -> keySource().partitionId(null).build()),
        differs(
            "BeaconConfig standardBeacons",
            () -> beaconConfig().build(),
            () -> beaconConfig().standardBeacons(beacon().bitLength(9).build()).build()),
        differs(
            "BeaconConfig compoundBeacons",
            () -> beaconConfig().build(),
            () -> beaconConfig().compoundBeacons(compoundBeacon().name("d").build()).build()),
        differs(
            "BeaconConfig standardBeacons order",
            () -> beaconConfig().standardBeacons(beacon().build(), plainBeacon("x")).build(),
            () -> beaconConfig().standardBeacons(plainBeacon("x"), beacon().build()).build()),
        differs(
            "BeaconConfig compoundBeacons order",
            () ->
                beaconConfig()
                    .compoundBeacons(compoundBeacon().build(), compoundBeacon().name("d").build())
                    .build(),
            () ->
                beaconConfig()
                    .compoundBeacons(compoundBeacon().name("d").build(), compoundBeacon().build())
                    .build()),
        differs(
            "BeaconConfig virtualFields order",
            () ->
                beaconConfig()
                    .virtualFields(virtualField().build(), virtualField().name("w").build())
                    .build(),
            () ->
                beaconConfig()
                    .virtualFields(virtualField().name("w").build(), virtualField().build())
                    .build()),
        differs(
            "BeaconConfig encryptedParts order",
            () ->
                beaconConfig()
                    .encryptedParts(encryptedPart().build(), encryptedPart().prefix("H-").build())
                    .build(),
            () ->
                beaconConfig()
                    .encryptedParts(encryptedPart().prefix("H-").build(), encryptedPart().build())
                    .build()),
        differs(
            "BeaconConfig signedParts order",
            () ->
                beaconConfig()
                    .signedParts(signedPart().build(), signedPart().name("h").build())
                    .build(),
            () ->
                beaconConfig()
                    .signedParts(signedPart().name("h").build(), signedPart().build())
                    .build()),
        differs(
            "BeaconConfig compoundBeacons unset",
            () -> beaconConfig().build(),
            () ->
                BeaconConfig.builder()
                    .standardBeacons(beacon().build())
                    .virtualFields(virtualField().build())
                    .encryptedParts(encryptedPart().prefix("G-").build())
                    .signedParts(signedPart().name("g").build())
                    .keyStore(KEY_STORE)
                    .keySource(keySource().build())
                    .build()),
        differs(
            "BeaconConfig virtualFields",
            () -> beaconConfig().build(),
            () -> beaconConfig().virtualFields(virtualField().name("w").build()).build()),
        differs(
            "BeaconConfig encryptedParts",
            () -> beaconConfig().build(),
            () -> beaconConfig().encryptedParts(encryptedPart().prefix("H-").build()).build()),
        differs(
            "BeaconConfig signedParts",
            () -> beaconConfig().build(),
            () -> beaconConfig().signedParts(signedPart().name("h").build()).build()),
        differsByIdentity(
            "BeaconConfig keyStore, another instance",
            () -> beaconConfig().build(),
            () -> beaconConfig().keyStore(OTHER_KEY_STORE).build()),
        differs(
            "BeaconConfig keySource",
            () -> beaconConfig().build(),
            () -> beaconConfig().keySource(keySource().partitionId("q").build()).build()),
        differs(
            "ItemEncryptionSchema partitionKeyName",
            () -> schema().build(),
            () -> schema().partitionKeyName("pk2").build()),
        differs(
            "ItemEncryptionSchema sortKeyName",
            () -> schema().build(),
            () -> schema().sortKeyName("sk2").build()),
        differs(
            "ItemEncryptionSchema sortKeyName unset",
            () -> schema().build(),
            () -> schema().sortKeyName(null).build()),
        differs(
            "ItemEncryptionSchema an action",
            () -> schema().build(),
            () ->
                ItemEncryptionSchema.builder()
                    .partitionKeyName("pk")
                    .sortKeyName("sk")
                    .signOnly("e", "s")
                    .signAndIncludeInEncryptionContext("c")
                    .doNothing("d")
                    .doNothingPrefix("u_")
                    .signAndIncludePrimaryKeysInEncryptionContext(true)
                    .build()),
        differs(
            "ItemEncryptionSchema an added attribute",
            () -> schema().build(),
            () -> schema().signOnly("e2").build()),
        differs(
            "ItemEncryptionSchema key action",
            () -> schema().build(),
            () -> schema().signAndIncludePrimaryKeysInEncryptionContext(false).build()),
        differs(
            "ItemEncryptionSchema key action from the flag vs another listed",
            () -> schema().build(),
            () ->
                schema()
                    .signAndIncludePrimaryKeysInEncryptionContext(false)
                    .signOnly("pk")
                    .build()),
        differs(
            "ItemEncryptionSchema doNothingPrefix",
            () -> schema().build(),
            () -> schema().doNothingPrefix("v_").build()),
        differs(
            "ItemEncryptionSchema doNothingPrefix unset",
            () -> schema().build(),
            () -> schema().doNothingPrefix(null).build()),
        differs(
            "DynamoDbTableEncryptionConfig tableName",
            () -> table().build(),
            () -> table().tableName("u").build()),
        differs(
            "DynamoDbTableEncryptionConfig logicalTableName",
            () -> table().build(),
            () -> table().logicalTableName("m").build()),
        differs(
            "DynamoDbTableEncryptionConfig logicalTableName defaulted",
            () -> table().build(),
            () -> table().logicalTableName(null).build()),
        differs(
            "DynamoDbTableEncryptionConfig schema",
            () -> table().build(),
            () -> table().schema(schema().doNothingPrefix("v_").build()).build()),
        differsByIdentity(
            "DynamoDbTableEncryptionConfig keyring, another instance",
            () -> table().build(),
            () -> table().keyring(OTHER_KEYRING).build()),
        differs(
            "DynamoDbTableEncryptionConfig cmm instead of keyring",
            () -> table().build(),
            () -> table().keyring(null).cmm(CMM).build()),
        differsByIdentity(
            "DynamoDbTableEncryptionConfig cmm, another instance",
            () -> table().keyring(null).cmm(CMM).build(),
            () -> table().keyring(null).cmm(OTHER_CMM).build()),
        differs(
            "DynamoDbTableEncryptionConfig algorithmSuite",
            () -> table().build(),
            () ->
                table()
                    .algorithmSuite(
                        DbeAlgorithmSuite
                            .ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384)
                    .build()),
        differs(
            "DynamoDbTableEncryptionConfig algorithmSuite unset",
            () -> table().build(),
            () -> table().algorithmSuite(null).build()),
        differs(
            "DynamoDbTableEncryptionConfig plaintextOverride",
            () -> table().build(),
            () ->
                table()
                    .plaintextOverride(
                        PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
                    .build()),
        differs(
            "DynamoDbTableEncryptionConfig beaconConfig",
            () -> table().build(),
            () ->
                table()
                    .beaconConfig(
                        beaconConfig().keySource(keySource().partitionId("q").build()).build())
                    .build()),
        differs(
            "DynamoDbTableEncryptionConfig beaconConfig unset",
            () -> table().build(),
            () -> table().beaconConfig(null).build()));
  }

  private static UnequalCase differs(
      String label, Supplier<Object> fixture, Supplier<Object> changed) {
    return new UnequalCase(label, fixture, changed, false);
  }

  private static UnequalCase differsByIdentity(
      String label, Supplier<Object> fixture, Supplier<Object> changed) {
    return new UnequalCase(label, fixture, changed, true);
  }

  @Test
  void objectsWithTheSameValuesAreEqualAndHashAlike() {
    for (EqualCase c : equalCases()) {
      Object first = c.first().get();
      Object second = c.second().get();
      assertNotSame(first, second, c.label());
      assertEquals(first, second, c.label());
      assertEquals(second, first, c.label());
      assertEquals(first.hashCode(), second.hashCode(), c.label());
      assertEquals(first.toString(), second.toString(), c.label());
    }
  }

  @Test
  void objectsThatDifferInOneSettingAreNotEqual() {
    for (UnequalCase c : unequalCases()) {
      Object fixture = c.fixture().get();
      Object changed = c.changed().get();
      assertNotEquals(fixture, changed, c.label());
      assertNotEquals(changed, fixture, c.label());
      if (!c.printsAlike()) {
        assertNotEquals(fixture.toString(), changed.toString(), c.label());
      }
    }
  }

  @Test
  void noObjectEqualsNullOrAnotherType() {
    for (EqualCase c : equalCases()) {
      Object value = c.first().get();
      assertFalse(value.equals(null), c.label());
      assertFalse(value.equals(c.label()), c.label());
    }
  }

  @Test
  void toBuilderBuildsAnEqualObject() {
    for (EqualCase c : equalCases()) {
      Object value = c.first().get();
      if (value instanceof BeaconStyle
          || value instanceof CompoundBeaconConstructor
          || value instanceof CompoundBeaconConstructorPart) {
        continue; // built by factories, with no builder
      }
      Object copy = rebuild(value);
      assertNotSame(value, copy, c.label());
      assertEquals(value, copy, c.label());
      assertEquals(value.toString(), copy.toString(), c.label());
      // equals and toString ignore the order of a schema's actions; the accessor promises it.
      if (value instanceof ItemEncryptionSchema) {
        ItemEncryptionSchema schema = (ItemEncryptionSchema) value;
        assertEquals(
            Collections.unmodifiableList(
                new ArrayList<>(schema.attributeActionsOnEncrypt().keySet())),
            Collections.unmodifiableList(
                new ArrayList<>(
                    ((ItemEncryptionSchema) copy).attributeActionsOnEncrypt().keySet())),
            c.label());
      }
    }
  }

  // The factory-built classes have no builder; every other class's copy is rebuilt here.
  private static Object rebuild(Object value) {
    if (value instanceof StandardBeacon) {
      StandardBeacon v = (StandardBeacon) value;
      return v.toBuilder().build();
    }
    if (value instanceof EncryptedPart) {
      EncryptedPart v = (EncryptedPart) value;
      return v.toBuilder().build();
    }
    if (value instanceof SignedPart) {
      SignedPart v = (SignedPart) value;
      return v.toBuilder().build();
    }
    if (value instanceof CompoundBeacon) {
      CompoundBeacon v = (CompoundBeacon) value;
      return v.toBuilder().build();
    }
    if (value instanceof VirtualPart) {
      VirtualPart v = (VirtualPart) value;
      return v.toBuilder().build();
    }
    if (value instanceof VirtualField) {
      VirtualField v = (VirtualField) value;
      return v.toBuilder().build();
    }
    if (value instanceof BeaconKeySource) {
      BeaconKeySource v = (BeaconKeySource) value;
      return v.toBuilder().build();
    }
    if (value instanceof BeaconConfig) {
      BeaconConfig v = (BeaconConfig) value;
      return v.toBuilder().build();
    }
    if (value instanceof ItemEncryptionSchema) {
      ItemEncryptionSchema v = (ItemEncryptionSchema) value;
      return v.toBuilder().build();
    }
    if (value instanceof DynamoDbTableEncryptionConfig) {
      DynamoDbTableEncryptionConfig v = (DynamoDbTableEncryptionConfig) value;
      return v.toBuilder().build();
    }
    throw new AssertionError("No toBuilder() case for " + value.getClass().getName());
  }

  @Test
  void aDefaultedValueStaysADefaultInTheCopy() {
    StandardBeacon beacon = plainBeacon("b").toBuilder().name("c").build();
    assertEquals("c", beacon.location(), "StandardBeacon location follows the copy's name");

    DynamoDbTableEncryptionConfig table =
        table().logicalTableName(null).build().toBuilder().tableName("u").build();
    assertEquals("u", table.logicalTableName(), "logicalTableName follows the copy's table name");

    ItemEncryptionSchema schema =
        schema().build().toBuilder().signAndIncludePrimaryKeysInEncryptionContext(false).build();
    assertEquals(
        CryptoAction.SIGN_ONLY,
        schema.attributeActionsOnEncrypt().get("pk"),
        "ItemEncryptionSchema key actions follow the copy's flag");
  }

  // An explicit value equals its default, but a copy keeps it explicit, so it doesn't follow a
  // change the default would have followed.
  @Test
  void anExplicitValueStaysExplicitInTheCopy() {
    StandardBeacon beacon =
        StandardBeacon.builder().name("b").bitLength(8).location("b").build().toBuilder()
            .name("c")
            .build();
    assertEquals("b", beacon.location(), "StandardBeacon location set to the name");

    DynamoDbTableEncryptionConfig table =
        table().logicalTableName("t").build().toBuilder().tableName("u").build();
    assertEquals("t", table.logicalTableName(), "logicalTableName set to the table name");

    ItemEncryptionSchema schema =
        schema().signAndIncludeInEncryptionContext("pk").build().toBuilder()
            .signAndIncludePrimaryKeysInEncryptionContext(false)
            .build();
    assertEquals(
        CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,
        schema.attributeActionsOnEncrypt().get("pk"),
        "ItemEncryptionSchema key listed with an action");
  }

  @Test
  void toStringNamesComponentsByClassAndNeverPrintsThem() {
    final class PrintedWith {
      private final Object value;
      private final String component;

      PrintedWith(Object value, String component) {
        this.value = value;
        this.component = component;
      }

      public Object value() {
        return value;
      }

      public String component() {
        return component;
      }
    }
    String component = SecretPrintingComponent.class.getName();
    List<PrintedWith> cases =
        Arrays.asList(
            new PrintedWith(keySource().build(), "cache=" + component),
            new PrintedWith(
                beaconConfig().build(),
                "keyStore=" + SecretPrintingKeyStore.class.getName() + ", "),
            new PrintedWith(table().build(), "keyring=" + component),
            new PrintedWith(table().keyring(null).cmm(CMM).build(), "cmm=" + component));
    for (PrintedWith c : cases) {
      String printed = c.value().toString();
      String label = c.value().getClass().getSimpleName();
      assertFalse(printed.contains(SECRET), label + ": " + printed);
      assertTrue(printed.contains(c.component()), label + ": " + printed);
    }
  }

  @Test
  void toStringUsesTheSdkFormAndLeavesOutUnsetFields() {
    assertEquals(
        "StandardBeacon(name=b, bitLength=8, location=b)",
        plainBeacon("b").toString(),
        "StandardBeacon");
    assertEquals(
        "SignedPart(name=s, prefix=S-)",
        signedPart().location(null).build().toString(),
        "SignedPart");
    assertEquals(
        "BeaconKeySource(beaconKeyId=k, cacheTtl=PT1M, cache="
            + SecretPrintingComponent.class.getName()
            + ")",
        keySource().partitionId(null).build().toString(),
        "BeaconKeySource");
    assertEquals(
        "DynamoDbTableEncryptionConfig(tableName=t, logicalTableName=t, "
            + "schema=ItemEncryptionSchema(partitionKeyName=pk, attributeActionsOnEncrypt={e=ENCRYPT_AND_SIGN, pk=SIGN_ONLY}), "
            + "cmm="
            + SecretPrintingComponent.class.getName()
            + ", plaintextOverride=FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)",
        DynamoDbTableEncryptionConfig.builder()
            .tableName("t")
            .schema(
                ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("e").build())
            .cmm(CMM)
            .build()
            .toString(),
        "DynamoDbTableEncryptionConfig");
    assertEquals(
        "BeaconStyle(style=SharedSet, sharedWith=StandardBeacon(name=x, bitLength=8, location=x))",
        BeaconStyle.sharedSet(plainBeacon("x")).toString(),
        "BeaconStyle");
    assertEquals(
        "BeaconStyle(style=PartOnly)", BeaconStyle.partOnly().toString(), "BeaconStyle partOnly");
    assertEquals(
        "CompoundBeaconConstructorPart(signedPart=SignedPart(name=s, prefix=S-), required=false)",
        CompoundBeaconConstructorPart.optional(signedPart().location(null).build()).toString(),
        "CompoundBeaconConstructorPart");
    assertEquals(
        "CompoundBeacon(name=c, separator=.)",
        CompoundBeacon.builder().name("c").separator('.').build().toString(),
        "CompoundBeacon");
  }

  /**
   * A keyring, CMM and cache whose own toString prints key material and whose equals is too loose.
   */
  private static final class SecretPrintingComponent
      implements Keyring, CryptographicMaterialsManager, CryptographicMaterialsCache {

    private int hashCalls;

    @Override
    public String toString() {
      return SECRET;
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof SecretPrintingComponent;
    }

    @Override
    public int hashCode() {
      return hashCalls++;
    }

    @Override
    public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public GetEncryptionMaterialsResponse getEncryptionMaterials(
        GetEncryptionMaterialsRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public GetCacheEntryResponse getCacheEntry(GetCacheEntryRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public PutCacheEntryResponse putCacheEntry(PutCacheEntryRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public DeleteCacheEntryResponse deleteCacheEntry(DeleteCacheEntryRequest request) {
      throw new UnsupportedOperationException();
    }
  }

  /** A key store like {@link SecretPrintingComponent}. */
  private static final class SecretPrintingKeyStore implements KeyStore {

    private int hashCalls;

    @Override
    public String toString() {
      return SECRET;
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof SecretPrintingKeyStore;
    }

    @Override
    public int hashCode() {
      return hashCalls++;
    }

    @Override
    public GetActiveBranchKeyResponse getActiveBranchKey(GetActiveBranchKeyRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public GetBranchKeyVersionResponse getBranchKeyVersion(GetBranchKeyVersionRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public GetBeaconKeyResponse getBeaconKey(GetBeaconKeyRequest request) {
      throw new UnsupportedOperationException();
    }

    @Override
    public GetKeyStoreInfoResponse getKeyStoreInfo(GetKeyStoreInfoRequest request) {
      throw new UnsupportedOperationException();
    }
  }
}
