// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * {@link BeaconConfig.Builder#build()} rejects a beacon, part or virtual field object that differs
 * from the one listed.
 */
class BeaconReferencesTest {

  private static final StandardBeacon LISTED = beacon("secret").build();
  private static final SignedPart SIGNED =
      SignedPart.builder().name("signed").prefix("S-").location("a.b").build();
  private static final EncryptedPart ENCRYPTED =
      EncryptedPart.builder().beacon(LISTED).prefix("E-").build();

  private static StandardBeacon.Builder beacon(String name) {
    return StandardBeacon.builder().name(name).bitLength(16);
  }

  private static BeaconConfig.Builder config(StandardBeacon... beacons) {
    return BeaconConfig.builder()
        .standardBeacons(beacons)
        .keyStore(
            TestKeyStore.returning(
                "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8)))
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static StandardBeacon sharing(StandardBeacon other) {
    return beacon("shared").style(BeaconStyle.shared(other)).build();
  }

  private static StandardBeacon sharingSet(StandardBeacon other) {
    return beacon("shared_set").style(BeaconStyle.sharedSet(other)).build();
  }

  private static CompoundBeacon compound(EncryptedPart part) {
    return CompoundBeacon.builder().name("c").separator('.').encrypted(part).build();
  }

  // The compound beacon lists SIGNED and ENCRYPTED; its one constructor passes `parts`.
  private static CompoundBeacon constructing(CompoundBeaconConstructorPart... parts) {
    return CompoundBeacon.builder()
        .name("c")
        .separator('.')
        .signed(SIGNED)
        .encrypted(ENCRYPTED)
        .constructors(CompoundBeaconConstructor.of(parts))
        .build();
  }

  private static VirtualField field(String name, String location) {
    return VirtualField.builder()
        .name(name)
        .parts(VirtualPart.builder().location(location).build())
        .build();
  }

  private static final VirtualField LISTED_FIELD = field("secret", "a");
  private static final VirtualField OTHER_FIELD = field("secret", "b");

  /**
   * A configuration that passes the given beacon where it refers to the listed one. The referrer
   * starts a message; {@code nested} is how a message about the passed beacon's field names it.
   */
  private static final class Reference {
    private final String label;
    private final String referrer;
    private final String nested;
    private final Function<StandardBeacon, BeaconConfig.Builder> withPassed;

    private Reference(
        String label,
        String referrer,
        String nested,
        Function<StandardBeacon, BeaconConfig.Builder> withPassed) {
      this.label = label;
      this.referrer = referrer;
      this.nested = nested;
      this.withPassed = withPassed;
    }

    public String label() {
      return label;
    }

    public String referrer() {
      return referrer;
    }

    public String nested() {
      return nested;
    }

    public Function<StandardBeacon, BeaconConfig.Builder> withPassed() {
      return withPassed;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Reference)) {
        return false;
      }
      Reference that = (Reference) other;
      return Objects.equals(label, that.label)
          && Objects.equals(referrer, that.referrer)
          && Objects.equals(nested, that.nested)
          && Objects.equals(withPassed, that.withPassed);
    }

    @Override
    public int hashCode() {
      return Objects.hash(label, referrer, nested, withPassed);
    }

    @Override
    public String toString() {
      return "Reference[label="
          + label
          + ", referrer="
          + referrer
          + ", nested="
          + nested
          + ", withPassed="
          + withPassed
          + "]";
    }
  }

  private static List<Reference> beaconReferences() {
    return Arrays.asList(
        new Reference(
            "shared style",
            "Standard beacon shared's style",
            "standard beacon shared's style",
            b -> config(LISTED, sharing(b))),
        new Reference(
            "shared-set style",
            "Standard beacon shared_set's style",
            "standard beacon shared_set's style",
            b -> config(LISTED, sharingSet(b))),
        new Reference(
            "shared encrypted part",
            "The shared encrypted part with prefix G-",
            "the shared encrypted part with prefix G-",
            b ->
                config(LISTED)
                    .encryptedParts(EncryptedPart.builder().beacon(b).prefix("G-").build())),
        new Reference(
            "compound beacon's encrypted part",
            "Compound beacon c's encrypted part with prefix E-",
            "compound beacon c's encrypted part with prefix E-",
            b ->
                config(LISTED)
                    .compoundBeacons(
                        compound(EncryptedPart.builder().beacon(b).prefix("E-").build()))));
  }

  // The beacon references, and a constructor part's encrypted part, which is matched as a part.
  private static List<Reference> fieldReferences() {
    List<Reference> references = new ArrayList<>(beaconReferences());
    references.add(
        new Reference(
            "constructor part",
            "A constructor of compound beacon c",
            "a constructor of compound beacon c",
            b ->
                config(LISTED)
                    .compoundBeacons(
                        constructing(
                            CompoundBeaconConstructorPart.required(
                                EncryptedPart.builder().beacon(b).prefix("E-").build())))));
    return references;
  }

  @Test
  void theListedBeaconItselfMatches() {
    for (Reference r : beaconReferences()) {
      assertDoesNotThrow(() -> r.withPassed().apply(LISTED).build(), r.label());
    }
  }

  @Test
  void anEqualBeaconBuiltSeparatelyMatches() {
    List<Supplier<StandardBeacon>> equalToListed =
        Arrays.asList(
            () -> beacon("secret").build(),
            // The listed beacon's location defaults to its name.
            () -> beacon("secret").location("secret").build());
    for (Reference r : beaconReferences()) {
      for (Supplier<StandardBeacon> passed : equalToListed) {
        assertDoesNotThrow(
            () -> r.withPassed().apply(passed.get()).build(), r.label() + ": " + passed.get());
      }
    }
  }

  @Test
  void aBeaconThatDiffersInOneSettingIsRejectedByBuild() {
    final class Difference {
      private final String field;
      private final StandardBeacon passed;

      Difference(String field, StandardBeacon passed) {
        this.field = field;
        this.passed = passed;
      }

      public String field() {
        return field;
      }

      public StandardBeacon passed() {
        return passed;
      }
    }
    List<Difference> differences =
        Arrays.asList(
            new Difference("bitLength", beacon("secret").bitLength(8).build()),
            new Difference("location", beacon("secret").location("other").build()),
            new Difference("style", beacon("secret").style(BeaconStyle.partOnly()).build()));
    for (Reference r : beaconReferences()) {
      for (Difference d : differences) {
        BeaconConfig.Builder builder = r.withPassed().apply(d.passed());
        String message =
            assertThrowsExactly(InvalidConfigurationException.class, builder::build, r.label())
                .getMessage();
        assertEquals(
            r.referrer()
                + " is given "
                + d.passed()
                + ", but standardBeacons lists "
                + LISTED
                + "; they differ in "
                + d.field()
                + ". Pass the object listed in standardBeacons.",
            message,
            r.label() + ", " + d.field());
      }
    }
  }

  @Test
  void aConstructorPartMatchesTheListedPartOrAnEqualOne() {
    BeaconConfig.Builder same =
        config(LISTED)
            .compoundBeacons(
                constructing(
                    CompoundBeaconConstructorPart.required(SIGNED),
                    CompoundBeaconConstructorPart.optional(ENCRYPTED)));
    assertDoesNotThrow(same::build);

    SignedPart signed = SignedPart.builder().name("signed").prefix("S-").location("a.b").build();
    EncryptedPart encrypted =
        EncryptedPart.builder()
            .beacon(beacon("secret").location("secret").build())
            .prefix("E-")
            .build();
    BeaconConfig.Builder equal =
        config(LISTED)
            .compoundBeacons(
                constructing(
                    CompoundBeaconConstructorPart.required(signed),
                    CompoundBeaconConstructorPart.optional(encrypted)));
    assertDoesNotThrow(equal::build);
  }

  @Test
  void aConstructorPartThatDiffersFromTheListedPartIsRejectedByBuild() {
    final class Difference {
      private final String field;
      private final Object passed;
      private final Object listed;
      private final String listName;
      private final CompoundBeaconConstructorPart part;

      Difference(
          String field,
          Object passed,
          Object listed,
          String listName,
          CompoundBeaconConstructorPart part) {
        this.field = field;
        this.passed = passed;
        this.listed = listed;
        this.listName = listName;
        this.part = part;
      }

      public String field() {
        return field;
      }

      public Object passed() {
        return passed;
      }

      public Object listed() {
        return listed;
      }

      public String listName() {
        return listName;
      }

      public CompoundBeaconConstructorPart part() {
        return part;
      }
    }
    SignedPart otherPrefix =
        SignedPart.builder().name("signed").prefix("T-").location("a.b").build();
    SignedPart otherLocation = SignedPart.builder().name("signed").prefix("S-").build();
    EncryptedPart otherBeacon =
        EncryptedPart.builder().beacon(beacon("secret").bitLength(8).build()).prefix("E-").build();
    EncryptedPart otherEncryptedPrefix =
        EncryptedPart.builder().beacon(LISTED).prefix("F-").build();
    SignedPart signedNamedLikeEncrypted = SignedPart.builder().name("secret").prefix("E-").build();
    EncryptedPart encryptedNamedLikeSigned =
        EncryptedPart.builder().beacon(beacon("signed").build()).prefix("S-").build();
    String own = "compound beacon c's ";
    List<Difference> differences =
        Arrays.asList(
            new Difference(
                "prefix",
                otherPrefix,
                SIGNED,
                own + "signed parts",
                CompoundBeaconConstructorPart.required(otherPrefix)),
            new Difference(
                "location",
                otherLocation,
                SIGNED,
                own + "signed parts",
                CompoundBeaconConstructorPart.required(otherLocation)),
            new Difference(
                "beacon",
                otherBeacon,
                ENCRYPTED,
                own + "encrypted parts",
                CompoundBeaconConstructorPart.required(otherBeacon)),
            new Difference(
                "prefix",
                otherEncryptedPrefix,
                ENCRYPTED,
                own + "encrypted parts",
                CompoundBeaconConstructorPart.optional(otherEncryptedPrefix)),
            new Difference(
                "kind (SignedPart vs EncryptedPart)",
                signedNamedLikeEncrypted,
                ENCRYPTED,
                own + "encrypted parts",
                CompoundBeaconConstructorPart.required(signedNamedLikeEncrypted)),
            new Difference(
                "kind (EncryptedPart vs SignedPart)",
                encryptedNamedLikeSigned,
                SIGNED,
                own + "signed parts",
                CompoundBeaconConstructorPart.required(encryptedNamedLikeSigned)));
    for (Difference d : differences) {
      BeaconConfig.Builder builder = config(LISTED).compoundBeacons(constructing(d.part()));
      String message =
          assertThrowsExactly(InvalidConfigurationException.class, builder::build, d.field())
              .getMessage();
      assertEquals(
          "A constructor of compound beacon c is given "
              + d.passed()
              + ", but "
              + d.listName()
              + " lists "
              + d.listed()
              + "; they differ in "
              + d.field()
              + ". Pass the object listed in "
              + d.listName()
              + ".",
          message,
          d.field());
    }
  }

  // The constructor's name resolves to the shared parts when the beacon has no part of that name.
  @Test
  void aConstructorPartIsMatchedAgainstTheSharedParts() {
    SignedPart sharedSigned = SignedPart.builder().name("building").prefix("B-").build();
    SignedPart otherPrefix = SignedPart.builder().name("building").prefix("C-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(otherPrefix)))
            .build();
    BeaconConfig.Builder builder =
        config(LISTED).signedParts(sharedSigned).compoundBeacons(compound);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + otherPrefix
            + ", but signedParts lists "
            + sharedSigned
            + "; they differ in prefix. Pass the object listed in signedParts.",
        message);
  }

  @Test
  void aConstructorPartIsMatchedAgainstTheSharedEncryptedParts() {
    EncryptedPart sharedEncrypted = EncryptedPart.builder().beacon(LISTED).prefix("G-").build();
    EncryptedPart otherPrefix = EncryptedPart.builder().beacon(LISTED).prefix("H-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(otherPrefix)))
            .build();
    BeaconConfig.Builder builder =
        config(LISTED).encryptedParts(sharedEncrypted).compoundBeacons(compound);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + otherPrefix
            + ", but encryptedParts lists "
            + sharedEncrypted
            + "; they differ in prefix. Pass the object listed in encryptedParts.",
        message);
  }

  // The first mismatch throws: styles are checked before constructors.
  @Test
  void stylesAreCheckedBeforeConstructors() {
    StandardBeacon otherLength = beacon("secret").bitLength(8).build();
    SignedPart otherPrefix =
        SignedPart.builder().name("signed").prefix("T-").location("a.b").build();
    BeaconConfig.Builder builder =
        config(LISTED, sharing(otherLength))
            .compoundBeacons(constructing(CompoundBeaconConstructorPart.required(otherPrefix)));

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Standard beacon shared's style is given "
            + otherLength
            + ", but standardBeacons lists "
            + LISTED
            + "; they differ in bitLength. Pass the object listed in standardBeacons.",
        message);
  }

  @Test
  void sharedEncryptedPartsAreCheckedBeforeCompoundBeacons() {
    StandardBeacon otherLength = beacon("secret").bitLength(8).build();
    EncryptedPart sharedMismatch = EncryptedPart.builder().beacon(otherLength).prefix("G-").build();
    EncryptedPart ownMismatch =
        EncryptedPart.builder().beacon(beacon("secret").bitLength(9).build()).prefix("E-").build();
    BeaconConfig.Builder builder =
        config(LISTED).encryptedParts(sharedMismatch).compoundBeacons(compound(ownMismatch));

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "The shared encrypted part with prefix G- is given "
            + otherLength
            + ", but standardBeacons lists "
            + LISTED
            + "; they differ in bitLength. Pass the object listed in standardBeacons.",
        message);
  }

  @Test
  void aCompoundBeaconsOwnEncryptedPartsAreCheckedBeforeItsConstructors() {
    StandardBeacon otherLength = beacon("secret").bitLength(8).build();
    EncryptedPart ownMismatch = EncryptedPart.builder().beacon(otherLength).prefix("E-").build();
    SignedPart otherPrefix =
        SignedPart.builder().name("signed").prefix("T-").location("a.b").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(SIGNED)
            .encrypted(ownMismatch)
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(otherPrefix)))
            .build();
    BeaconConfig.Builder builder = config(LISTED).compoundBeacons(compound);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Compound beacon c's encrypted part with prefix E- is given "
            + otherLength
            + ", but standardBeacons lists "
            + LISTED
            + "; they differ in bitLength. Pass the object listed in standardBeacons.",
        message);
  }

  @Test
  void aMissingRequiredValueIsReportedBeforeAMismatch() {
    BeaconConfig.Builder builder =
        config(LISTED, sharing(beacon("secret").bitLength(8).build())).keyStore(null);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals("Missing value for required field `keyStore`", message);
  }

  // Conversion accepts a name in both the beacon's own signed and own encrypted parts and uses the
  // signed part, so a constructor passing the encrypted part is rejected here.
  @Test
  void aNameInBothOwnPartListsIsMatchedAgainstTheOwnSignedPart() {
    SignedPart ownSigned = SignedPart.builder().name("secret").prefix("S-").build();
    EncryptedPart ownEncrypted = EncryptedPart.builder().beacon(LISTED).prefix("E-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(ownSigned)
            .encrypted(ownEncrypted)
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(ownEncrypted)))
            .build();
    BeaconConfig.Builder builder = config(LISTED).compoundBeacons(compound);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + ownEncrypted
            + ", but compound beacon c's signed parts lists "
            + ownSigned
            + "; they differ in kind (EncryptedPart vs SignedPart). Pass the object listed in compound beacon c's "
            + "signed parts.",
        message);
  }

  // Conversion rejects a part name listed twice (BeaconConfigConverterTest pins the messages), so
  // the constructor isn't matched against either part.
  @Test
  void aPartNameListedTwiceIsLeftToConversion() {
    SignedPart shared = SignedPart.builder().name("signed").prefix("G-").build();
    BeaconConfig.Builder ownAndShared =
        config(LISTED)
            .signedParts(shared)
            .compoundBeacons(constructing(CompoundBeaconConstructorPart.required(shared)));
    assertDoesNotThrow(ownAndShared::build, "own and shared");

    EncryptedPart sharedEncrypted = EncryptedPart.builder().beacon(LISTED).prefix("G-").build();
    SignedPart sharedSigned = SignedPart.builder().name("secret").prefix("H-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(sharedEncrypted)))
            .build();
    BeaconConfig.Builder sharedTwice =
        config(LISTED)
            .signedParts(sharedSigned)
            .encryptedParts(sharedEncrypted)
            .compoundBeacons(compound);
    assertDoesNotThrow(sharedTwice::build, "shared signed and shared encrypted");

    SignedPart again = SignedPart.builder().name("building").prefix("J-").build();
    SignedPart passed = SignedPart.builder().name("building").prefix("K-").build();
    CompoundBeacon naming =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(passed)))
            .build();
    BeaconConfig.Builder twiceInOneList =
        config(LISTED)
            .signedParts(again, SignedPart.builder().name("building").prefix("L-").build())
            .compoundBeacons(naming);
    assertDoesNotThrow(twiceInOneList::build, "twice in the shared signed parts");

    SignedPart ownAgain = SignedPart.builder().name("signed").prefix("M-").build();
    CompoundBeacon ownSignedTwice =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(SIGNED, ownAgain)
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(
                        SignedPart.builder().name("signed").prefix("Q-").build())))
            .build();
    assertDoesNotThrow(
        () -> config(LISTED).compoundBeacons(ownSignedTwice).build(),
        "twice in the own signed parts");

    EncryptedPart encryptedAgain = EncryptedPart.builder().beacon(LISTED).prefix("N-").build();
    EncryptedPart passedEncrypted = EncryptedPart.builder().beacon(LISTED).prefix("P-").build();
    CompoundBeacon ownEncryptedTwice =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .encrypted(ENCRYPTED, encryptedAgain)
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(passedEncrypted)))
            .build();
    assertDoesNotThrow(
        () -> config(LISTED).compoundBeacons(ownEncryptedTwice).build(),
        "twice in the own encrypted parts");

    CompoundBeacon namingEncrypted =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(passedEncrypted)))
            .build();
    assertDoesNotThrow(
        () ->
            config(LISTED)
                .encryptedParts(sharedEncrypted, encryptedAgain)
                .compoundBeacons(namingEncrypted)
                .build(),
        "twice in the shared encrypted parts");

    CompoundBeacon ownEncrypted =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .encrypted(ENCRYPTED)
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(passedEncrypted)))
            .build();
    assertDoesNotThrow(
        () -> config(LISTED).encryptedParts(sharedEncrypted).compoundBeacons(ownEncrypted).build(),
        "own encrypted and shared encrypted");
  }

  // Conversion rejects the name ("Duplicate StandardBeacon name : secret"), so a beacon passed
  // under
  // it isn't matched against either listed beacon.
  @Test
  void aBeaconNameListedTwiceIsLeftToConversion() {
    StandardBeacon again = beacon("secret").bitLength(8).build();
    StandardBeacon differing = beacon("secret").bitLength(9).build();
    assertDoesNotThrow(() -> config(LISTED, again, sharing(differing)).build(), "shared style");
    assertDoesNotThrow(
        () ->
            config(LISTED, again)
                .encryptedParts(EncryptedPart.builder().beacon(differing).prefix("G-").build())
                .build(),
        "shared encrypted part");
    assertDoesNotThrow(
        () ->
            config(LISTED, again)
                .compoundBeacons(
                    compound(EncryptedPart.builder().beacon(differing).prefix("E-").build()))
                .build(),
        "compound beacon's encrypted part");
  }

  // Conversion rejects the beacon's own encrypted part before the constructors ("Compound beacon c
  // refers to standard beacon other_secret which is not configured."), so the constructor part
  // isn't
  // matched, whatever kind of part it passes.
  @Test
  void aConstructorPartNamingAnOwnEncryptedPartWithAnUnlistedBeaconIsLeftToConversion() {
    StandardBeacon unlisted = beacon("other_secret").build();
    EncryptedPart own = EncryptedPart.builder().beacon(unlisted).prefix("O-").build();
    List<CompoundBeaconConstructorPart> passings =
        Arrays.asList(
            CompoundBeaconConstructorPart.required(
                EncryptedPart.builder().beacon(unlisted).prefix("R-").build()),
            CompoundBeaconConstructorPart.required(
                SignedPart.builder().name("other_secret").prefix("R-").build()));
    for (CompoundBeaconConstructorPart passed : passings) {
      CompoundBeacon compound =
          CompoundBeacon.builder()
              .name("c")
              .separator('.')
              .encrypted(own)
              .constructors(CompoundBeaconConstructor.of(passed))
              .build();
      assertDoesNotThrow(() -> config(LISTED).compoundBeacons(compound).build(), passed.toString());
    }
  }

  // Conversion fails before it reads a compound beacon's constructors when one of its own encrypted
  // parts, or any shared encrypted part, has a beacon not listed exactly once, so none of its
  // constructor parts is matched.
  @Test
  void constructorPartsOfABeaconWithAnEncryptedPartNotListedOnceAreLeftToConversion() {
    StandardBeacon unlisted = beacon("other_secret").build();
    EncryptedPart shared = EncryptedPart.builder().beacon(unlisted).prefix("O-").build();
    EncryptedPart passed = EncryptedPart.builder().beacon(unlisted).prefix("R-").build();
    CompoundBeacon naming =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(passed)))
            .build();
    assertDoesNotThrow(
        () -> config(LISTED).encryptedParts(shared).compoundBeacons(naming).build(), "shared part");
    SignedPart otherSigned =
        SignedPart.builder().name("signed").prefix("X-").location("a.b").build();
    // Conversion rejects such a shared part first, whether or not a constructor names it.
    assertDoesNotThrow(
        () ->
            config(LISTED)
                .encryptedParts(shared)
                .compoundBeacons(constructing(CompoundBeaconConstructorPart.required(otherSigned)))
                .build(),
        "unnamed shared part");
    EncryptedPart otherPrefix = EncryptedPart.builder().beacon(LISTED).prefix("R-").build();
    assertDoesNotThrow(
        () ->
            config(LISTED, beacon("secret").bitLength(8).build())
                .compoundBeacons(constructing(CompoundBeaconConstructorPart.required(otherPrefix)))
                .build(),
        "own part over a beacon listed twice");

    StandardBeacon twice = beacon("twice").build();
    EncryptedPart sharedOverListedTwice =
        EncryptedPart.builder().beacon(twice).prefix("T-").build();
    EncryptedPart namedOverListedTwice = EncryptedPart.builder().beacon(twice).prefix("U-").build();
    CompoundBeacon namingTwice =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(namedOverListedTwice)))
            .build();
    assertDoesNotThrow(
        () ->
            config(LISTED, twice, beacon("twice").bitLength(8).build())
                .encryptedParts(sharedOverListedTwice)
                .compoundBeacons(namingTwice)
                .build(),
        "named shared part over a beacon listed twice");

    // A constructor's signed part is skipped too: conversion never reaches it.
    CompoundBeacon withUnlistedOwnPart =
        CompoundBeacon.builder()
            .name("c")
            .separator('.')
            .signed(SIGNED)
            .encrypted(EncryptedPart.builder().beacon(unlisted).prefix("E-").build())
            .constructors(
                CompoundBeaconConstructor.of(CompoundBeaconConstructorPart.required(otherSigned)))
            .build();
    assertDoesNotThrow(
        () -> config(LISTED).compoundBeacons(withUnlistedOwnPart).build(), "signed part");
  }

  // A compound beacon whose encrypted parts each have a beacon listed once still has its
  // constructors matched.
  @Test
  void constructorPartsAreMatchedWhenEveryEncryptedPartsBeaconIsListedOnce() {
    SignedPart otherSigned =
        SignedPart.builder().name("signed").prefix("X-").location("a.b").build();
    String message =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () ->
                    config(LISTED)
                        .compoundBeacons(
                            constructing(CompoundBeaconConstructorPart.required(otherSigned)))
                        .build())
            .getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + otherSigned
            + ", but compound beacon c's signed parts lists "
            + SIGNED
            + "; they differ in prefix. Pass the object listed in compound beacon c's signed parts.",
        message);
  }

  // A beacon's own name listed twice doesn't skip the checks it is the subject of: its field and
  // its style's beacon, which is listed once.
  @Test
  void aBeaconWhoseOwnNameIsListedTwiceIsStillChecked() {
    StandardBeacon overField =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    String fieldMessage =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () ->
                    config(overField, beacon("secret").bitLength(8).build())
                        .virtualFields(LISTED_FIELD)
                        .build())
            .getMessage();
    assertEquals(
        "Standard beacon secret is given "
            + OTHER_FIELD
            + ", but virtualFields lists "
            + LISTED_FIELD
            + "; they differ in parts. Pass the object listed in virtualFields.",
        fieldMessage);

    StandardBeacon otherLength = beacon("secret").bitLength(8).build();
    StandardBeacon shared = sharing(otherLength);
    String styleMessage =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () -> config(LISTED, shared, beacon("shared").build()).build())
            .getMessage();
    assertEquals(
        "Standard beacon shared's style is given "
            + otherLength
            + ", but standardBeacons lists "
            + LISTED
            + "; they differ in bitLength. Pass the object listed in standardBeacons.",
        styleMessage);
  }

  // The field of a beacon passed under a name listed twice is checked only after a match, so it
  // isn't checked.
  @Test
  void aBeaconPassedUnderANameListedTwiceIsNotCheckedForItsField() {
    StandardBeacon passed =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    assertDoesNotThrow(
        () ->
            config(LISTED, beacon("secret").bitLength(8).build(), sharing(passed))
                .virtualFields(LISTED_FIELD)
                .build());
  }

  @Test
  void aMismatchNamesEveryDifferingField() {
    StandardBeacon beacon =
        beacon("secret").bitLength(8).location("other").style(BeaconStyle.partOnly()).build();
    String beaconMessage =
        assertThrowsExactly(
                InvalidConfigurationException.class, () -> config(LISTED, sharing(beacon)).build())
            .getMessage();
    assertEquals(
        "Standard beacon shared's style is given "
            + beacon
            + ", but standardBeacons lists "
            + LISTED
            + "; they differ in bitLength, location, style. Pass the object listed in standardBeacons.",
        beaconMessage);

    SignedPart signed = SignedPart.builder().name("signed").prefix("T-").build();
    String signedMessage =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () ->
                    config(LISTED)
                        .compoundBeacons(
                            constructing(CompoundBeaconConstructorPart.required(signed)))
                        .build())
            .getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + signed
            + ", but compound beacon c's signed parts lists "
            + SIGNED
            + "; they differ in prefix, location. Pass the object listed in compound beacon c's signed parts.",
        signedMessage);

    EncryptedPart encrypted =
        EncryptedPart.builder().beacon(beacon("secret").bitLength(8).build()).prefix("F-").build();
    String encryptedMessage =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () ->
                    config(LISTED)
                        .compoundBeacons(
                            constructing(CompoundBeaconConstructorPart.required(encrypted)))
                        .build())
            .getMessage();
    assertEquals(
        "A constructor of compound beacon c is given "
            + encrypted
            + ", but compound beacon c's encrypted parts lists "
            + ENCRYPTED
            + "; they differ in beacon, prefix. Pass the object listed in compound beacon c's encrypted parts.",
        encryptedMessage);
  }

  // A cycle can't be built from equal objects: b's style holds a stand-in for a. The object check's
  // advice to pass the listed a can't be followed, so the share itself is reported, for the first
  // beacon listed.
  @Test
  void aShareCycleIsRejectedByBuild() {
    StandardBeacon b = beacon("b").style(BeaconStyle.shared(beacon("a").build())).build();
    StandardBeacon a = beacon("a").style(BeaconStyle.shared(b)).build();

    assertEquals(
        "Beacon a is shared with b, but b is itself shared with a. A beacon can only share with a beacon that is not "
            + "shared.",
        assertThrowsExactly(InvalidConfigurationException.class, () -> config(a, b).build())
            .getMessage());
  }

  @Test
  void aBeaconOverTheListedFieldOrAnEqualOneMatches() {
    for (VirtualField passed : Arrays.asList(LISTED_FIELD, field("secret", "a"))) {
      StandardBeacon beacon = StandardBeacon.builder().virtualField(passed).bitLength(16).build();
      assertDoesNotThrow(
          () -> config(beacon).virtualFields(LISTED_FIELD).build(), passed.toString());
    }
  }

  @Test
  void aBeaconOverAFieldThatDiffersFromTheListedOneIsRejectedByBuild() {
    StandardBeacon beacon =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    BeaconConfig.Builder builder = config(beacon).virtualFields(LISTED_FIELD);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Standard beacon secret is given "
            + OTHER_FIELD
            + ", but virtualFields lists "
            + LISTED_FIELD
            + "; they differ in parts. Pass the object listed in virtualFields.",
        message);
  }

  // Beacon equality leaves the field out, so a beacon passed for the listed one is checked for its
  // own field after it matched.
  @Test
  void aBeaconPassedToAStyleOrAPartIsCheckedForItsField() {
    StandardBeacon passed =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    for (Reference r : fieldReferences()) {
      BeaconConfig.Builder builder = r.withPassed().apply(passed).virtualFields(LISTED_FIELD);
      String message =
          assertThrowsExactly(InvalidConfigurationException.class, builder::build, r.label())
              .getMessage();
      assertEquals(
          "Standard beacon secret, passed to "
              + r.nested()
              + ", is given "
              + OTHER_FIELD
              + ", but virtualFields lists "
              + LISTED_FIELD
              + "; they differ in parts. Pass the object listed in virtualFields.",
          message,
          r.label());
    }
  }

  @Test
  void aBeaconPassedOverAnEqualFieldMatches() {
    StandardBeacon passed =
        StandardBeacon.builder().virtualField(field("secret", "a")).bitLength(16).build();
    for (Reference r : fieldReferences()) {
      assertDoesNotThrow(
          () -> r.withPassed().apply(passed).virtualFields(LISTED_FIELD).build(), r.label());
    }
  }

  @Test
  void aCopyOfTheBeaconKeepsItsField() {
    StandardBeacon copy =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build().toBuilder()
            .build();
    BeaconConfig.Builder builder = config(copy).virtualFields(LISTED_FIELD);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Standard beacon secret is given "
            + OTHER_FIELD
            + ", but virtualFields lists "
            + LISTED_FIELD
            + "; they differ in parts. Pass the object listed in virtualFields.",
        message);
  }

  // The location stays the field's name, so the beacon still hashes the field.
  @Test
  void renamingTheBeaconKeepsItsField() {
    StandardBeacon renamed =
        StandardBeacon.builder().virtualField(OTHER_FIELD).name("renamed").bitLength(16).build();
    BeaconConfig.Builder builder = config(renamed).virtualFields(LISTED_FIELD);

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Standard beacon renamed is given "
            + OTHER_FIELD
            + ", but virtualFields lists "
            + LISTED_FIELD
            + "; they differ in parts. Pass the object listed in virtualFields.",
        message);
  }

  @Test
  void aBeaconsFieldIsCheckedBeforeItsStyle() {
    StandardBeacon otherLength = beacon("secret").bitLength(8).build();
    StandardBeacon overField =
        StandardBeacon.builder()
            .virtualField(field("v", "b"))
            .bitLength(16)
            .style(BeaconStyle.shared(otherLength))
            .build();
    BeaconConfig.Builder builder = config(LISTED, overField).virtualFields(field("v", "a"));

    String message =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build).getMessage();
    assertEquals(
        "Standard beacon v is given "
            + field("v", "b")
            + ", but virtualFields lists "
            + field("v", "a")
            + "; they differ in parts. Pass the object listed in virtualFields.",
        message);
  }

  // Stricter than Dafny, which reads the attribute of that name when no field has it: a beacon
  // built
  // over a field means to hash the field.
  @Test
  void aBeaconOverAFieldThatIsNotListedIsRejectedByBuild() {
    StandardBeacon beacon =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    String expected =
        "Standard beacon secret is built over virtual field secret, but virtualFields lists no field named secret. "
            + "List the field in virtualFields.";

    assertEquals(
        expected,
        assertThrowsExactly(InvalidConfigurationException.class, () -> config(beacon).build())
            .getMessage(),
        "none listed");
    assertEquals(
        expected,
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () -> config(beacon).virtualFields(field("other", "b")).build())
            .getMessage(),
        "another name listed");
  }

  // A beacon passed in a style matches the name-built listed beacon, because equality leaves the
  // field out; its own field is then checked.
  @Test
  void aBeaconPassedOverAFieldThatIsNotListedIsRejectedByBuild() {
    StandardBeacon overField =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    String message =
        assertThrowsExactly(
                InvalidConfigurationException.class,
                () -> config(LISTED, sharing(overField)).build())
            .getMessage();
    assertEquals(
        "Standard beacon secret, passed to standard beacon shared's style, is built over virtual field secret, but "
            + "virtualFields lists no field named secret. List the field in virtualFields.",
        message);
  }

  // Conversion reports this ("Duplicate VirtualField name"); BeaconConfigConverterTest pins it.
  @Test
  void aFieldListedTwiceIsLeftToConversion() {
    StandardBeacon beacon =
        StandardBeacon.builder().virtualField(OTHER_FIELD).bitLength(16).build();
    assertDoesNotThrow(
        () -> config(beacon).virtualFields(LISTED_FIELD, field("secret", "c")).build());
  }

  // These are left to the checks at conversion, whose messages BeaconConfigConverterTest pins
  // ("which is not configured", "no part by that name").
  @Test
  void aNameWithNoListedObjectIsLeftToConversion() {
    StandardBeacon unlisted = beacon("other_secret").build();
    assertDoesNotThrow(() -> config(LISTED, sharing(unlisted)).build(), "shared style");
    assertDoesNotThrow(
        () ->
            config(LISTED)
                .encryptedParts(EncryptedPart.builder().beacon(unlisted).prefix("O-").build())
                .build(),
        "encrypted part");
    SignedPart unlistedPart = SignedPart.builder().name("building").prefix("B-").build();
    assertDoesNotThrow(
        () ->
            config(LISTED)
                .compoundBeacons(constructing(CompoundBeaconConstructorPart.required(unlistedPart)))
                .build(),
        "constructor part");
  }

  // ConfigToInfo.dfy IsValidShare rejects a share to a shared beacon only after conversion, and the
  // object check would first tell the caller to pass the listed beacon, which is what makes the
  // chain. So build() says what to change, whether the passed object is the listed one or not.
  @Test
  void aShareWithASharedBeaconIsRejectedWithWhatToChange() {
    StandardBeacon fruit =
        beacon("fruit").style(BeaconStyle.shared(beacon("basket").build())).build();
    String expected =
        "Beacon dessert is shared with fruit, but fruit is itself shared with basket. A beacon can only share with a "
            + "beacon that is not shared.";

    for (StandardBeacon passed : Arrays.asList(fruit, beacon("fruit").build())) {
      StandardBeacon dessert = beacon("dessert").style(BeaconStyle.shared(passed)).build();
      assertEquals(
          expected,
          assertThrowsExactly(
                  InvalidConfigurationException.class,
                  () -> config(dessert, fruit, beacon("basket").build()).build())
              .getMessage(),
          passed.toString());
    }
  }

  // A shared name listed twice is left to conversion's duplicate-name check, even when one copy is
  // itself shared.
  @Test
  void aShareWithANameListedTwiceIsLeftToConversion() {
    StandardBeacon fruit = beacon("fruit").build();
    StandardBeacon sharedFruit =
        beacon("fruit").style(BeaconStyle.shared(beacon("basket").build())).build();
    StandardBeacon dessert = beacon("dessert").style(BeaconStyle.shared(fruit)).build();

    assertDoesNotThrow(() -> config(dessert, sharedFruit, fruit, beacon("basket").build()).build());
  }

  @Test
  void aBeaconSharedWithItselfIsRejectedWithWhatToChange() {
    StandardBeacon self =
        beacon("secret").style(BeaconStyle.shared(beacon("secret").bitLength(1).build())).build();

    assertEquals(
        "Beacon secret is shared with itself. A beacon can only share with another beacon that is not shared.",
        assertThrowsExactly(InvalidConfigurationException.class, () -> config(self).build())
            .getMessage());
  }
}
