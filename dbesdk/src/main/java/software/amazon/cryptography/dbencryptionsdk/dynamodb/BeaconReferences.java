// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Supplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

// Checks that each beacon, part or virtual field object a BeaconConfig refers to equals the one
// listed under its name. The library uses the listed object and only the name of the passed one,
// as Dafny refers by name, so a passed object with other settings would be silently ignored.
//
// A beacon shared with a beacon that is itself shared, or with itself, is rejected first: the
// object
// check's advice to pass the listed beacon would build that chain. Conversion checks it again
// (ConfigToInfo.dfy IsValidShare).
//
// Some mistakes are left to the checks that run when the configuration is converted, because their
// messages say what is wrong: a name with no listed object, a part or virtual field name that
// conversion rejects for being listed twice, the beacon of a style or of a listed encrypted part
// under a name listed twice, and every constructor part of a compound beacon when one of its own
// encrypted parts, or any shared encrypted part, has a beacon not listed exactly once.
final class BeaconReferences {

  private static final String STANDARD_BEACONS = "standardBeacons";
  private static final String SIGNED_PARTS = "signedParts";
  private static final String ENCRYPTED_PARTS = "encryptedParts";
  private static final String VIRTUAL_FIELDS = "virtualFields";

  private BeaconReferences() {}

  // A listed part and the list that holds it, as the error message names it.
  private static final class Listed {
    private final Object part;
    private final String listName;

    private Listed(Object part, String listName) {
      this.part = part;
      this.listName = listName;
    }

    public Object part() {
      return part;
    }

    public String listName() {
      return listName;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Listed)) {
        return false;
      }
      Listed that = (Listed) other;
      return Objects.equals(part, that.part) && Objects.equals(listName, that.listName);
    }

    @Override
    public int hashCode() {
      return Objects.hash(part, listName);
    }

    @Override
    public String toString() {
      return "Listed[part=" + part + ", listName=" + listName + "]";
    }
  }

  static void check(BeaconConfig config) {
    for (StandardBeacon beacon : config.standardBeacons()) {
      checkVirtualField(beacon, config, () -> "standard beacon " + beacon.name());
      Optional<StandardBeacon> shared = beacon.style().flatMap(BeaconStyle::sharedWith);
      if (shared.isPresent()) {
        checkShareTarget(beacon, shared.get().name(), config);
        checkBeacon(shared.get(), config, () -> "standard beacon " + beacon.name() + "'s style");
      }
    }
    for (EncryptedPart part : config.encryptedParts()) {
      checkBeacon(
          part.beacon(), config, () -> "the shared encrypted part with prefix " + part.prefix());
    }
    for (CompoundBeacon compound : config.compoundBeacons()) {
      for (EncryptedPart part : compound.encrypted()) {
        checkBeacon(
            part.beacon(),
            config,
            () ->
                "compound beacon "
                    + compound.name()
                    + "'s encrypted part with prefix "
                    + part.prefix());
      }
      if (hasEncryptedPartWithoutOneListedBeacon(compound, config)) {
        continue;
      }
      for (CompoundBeaconConstructor constructor : compound.constructors()) {
        for (CompoundBeaconConstructorPart part : constructor.parts()) {
          checkConstructorPart(part, compound, config);
        }
      }
    }
  }

  // The beacon listed under the shared name must not be shared itself. A beacon shared with itself
  // finds itself under that name, and it is shared, so the same check catches it.
  private static void checkShareTarget(
      StandardBeacon beacon, String sharedName, BeaconConfig config) {
    Optional<StandardBeacon> targetShares =
        Optional.ofNullable(listedBeacon(config, sharedName))
            .flatMap(StandardBeacon::style)
            .flatMap(BeaconStyle::sharedWith);
    if (!targetShares.isPresent()) {
      return;
    }
    String message =
        sharedName.equals(beacon.name())
            ? "Beacon "
                + beacon.name()
                + " is shared with itself. A beacon can only share with another beacon that is not shared."
            : "Beacon "
                + beacon.name()
                + " is shared with "
                + sharedName
                + ", but "
                + sharedName
                + " is itself shared with "
                + targetShares.get().name()
                + ". A beacon can only share with a beacon that is not shared.";
    throw InvalidConfigurationException.builder().message(message).build();
  }

  private static void checkBeacon(
      StandardBeacon passed, BeaconConfig config, Supplier<String> referrer) {
    StandardBeacon listed = listedBeacon(config, passed.name());
    if (listed == null) {
      return;
    }
    if (!listed.equals(passed)) {
      throw mismatch(referrer, passed, listed, STANDARD_BEACONS, differences(passed, listed));
    }
    // Beacon equality leaves the virtual field out, so the passed beacon's own field is checked.
    checkVirtualField(
        passed,
        config,
        () -> "standard beacon " + passed.name() + ", passed to " + referrer.get() + ",");
  }

  // The standard beacon listed under the name; null when none is, or when conversion rejects the
  // name for being listed twice ("Duplicate StandardBeacon name").
  private static StandardBeacon listedBeacon(BeaconConfig config, String name) {
    List<StandardBeacon> listed = named(config.standardBeacons(), StandardBeacon::name, name);
    return listed.size() == 1 ? listed.get(0) : null;
  }

  // A field listed twice is left to conversion ("Duplicate VirtualField name"), like a part. An
  // unlisted one is rejected here: conversion would hash an encrypted attribute of that name
  // instead,
  // or report that no encrypted field has the name, which doesn't say the field is missing.
  private static void checkVirtualField(
      StandardBeacon beacon, BeaconConfig config, Supplier<String> referrer) {
    Optional<VirtualField> field = beacon.virtualField();
    if (!field.isPresent()) {
      return;
    }
    VirtualField passed = field.get();
    List<VirtualField> listed = named(config.virtualFields(), VirtualField::name, passed.name());
    if (listed.isEmpty()) {
      throw InvalidConfigurationException.builder()
          .message(
              sentence(referrer)
                  + " is built over virtual field "
                  + passed.name()
                  + ", but "
                  + VIRTUAL_FIELDS
                  + " lists no field named "
                  + passed.name()
                  + ". List the field in "
                  + VIRTUAL_FIELDS
                  + ".")
          .build();
    }
    if (listed.size() == 1 && !listed.get(0).equals(passed)) {
      // The names are equal, so only the parts can differ.
      throw mismatch(referrer, passed, listed.get(0), VIRTUAL_FIELDS, "parts");
    }
  }

  private static void checkConstructorPart(
      CompoundBeaconConstructorPart part, CompoundBeacon compound, BeaconConfig config) {
    Listed listed = listedPart(compound, config, part.name());
    if (listed == null) {
      return;
    }
    Object passed =
        part.signedPart().isPresent() ? part.signedPart().get() : part.encryptedPart().get();
    Supplier<String> referrer = () -> "a constructor of compound beacon " + compound.name();
    if (!listed.part().equals(passed)) {
      throw mismatch(
          referrer,
          passed,
          listed.part(),
          listed.listName(),
          partDifferences(passed, listed.part()));
    }
    if (passed instanceof EncryptedPart) {
      EncryptedPart encrypted = (EncryptedPart) passed;
      // As in checkBeacon: the part matched, but beacon equality leaves the virtual field out.
      checkVirtualField(
          encrypted.beacon(),
          config,
          () ->
              "standard beacon "
                  + encrypted.beacon().name()
                  + ", passed to "
                  + referrer.get()
                  + ",");
    }
  }

  // Dafny rejects these configurations before it reads any constructor, so a constructor check here
  // would point at a fix that conversion then rejects. A standard beacon listed twice fails in
  // AddStandardBeacons ("Duplicate StandardBeacon name"). A part whose beacon is not listed fails
  // in
  // GetEncryptedParts ("... refers to standard beacon N which is not configured.").
  // ConfigToInfo.dfy
  // ConvertVersionWithSource converts the shared parts before AddCompoundBeacons, and
  // CreateCompoundBeacon
  // converts a compound beacon's own parts before AddConstructors.
  private static boolean hasEncryptedPartWithoutOneListedBeacon(
      CompoundBeacon compound, BeaconConfig config) {
    for (EncryptedPart part : config.encryptedParts()) {
      if (!isListedOnce(part.beacon().name(), config)) {
        return true;
      }
    }
    for (EncryptedPart part : compound.encrypted()) {
      if (!isListedOnce(part.beacon().name(), config)) {
        return true;
      }
    }
    return false;
  }

  private static boolean isListedOnce(String beaconName, BeaconConfig config) {
    return named(config.standardBeacons(), StandardBeacon::name, beaconName).size() == 1;
  }

  // The part a constructor names, found in the order the configuration is converted in: the
  // beacon's own signed parts, the shared signed parts, its own encrypted parts, then the shared
  // encrypted parts. Null when no part has the name, or when conversion rejects the name for being
  // listed twice: twice in one list ("Duplicate part name ..."), in the beacon's own parts and the
  // shared parts ("... which is already defined as a global part."), or in both shared lists.
  // Matching against one of those parts would point the caller at the wrong fix. A name in both the
  // beacon's own signed and own encrypted parts is accepted by conversion, which uses the signed
  // part, so it is matched against that.
  private static Listed listedPart(CompoundBeacon compound, BeaconConfig config, String name) {
    List<SignedPart> ownSigned = named(compound.signed(), SignedPart::name, name);
    List<SignedPart> sharedSigned = named(config.signedParts(), SignedPart::name, name);
    List<EncryptedPart> ownEncrypted = named(compound.encrypted(), p -> p.beacon().name(), name);
    List<EncryptedPart> sharedEncrypted =
        named(config.encryptedParts(), p -> p.beacon().name(), name);
    boolean twiceInOneList =
        ownSigned.size() > 1
            || sharedSigned.size() > 1
            || ownEncrypted.size() > 1
            || sharedEncrypted.size() > 1;
    boolean own = !ownSigned.isEmpty() || !ownEncrypted.isEmpty();
    boolean shared = !sharedSigned.isEmpty() || !sharedEncrypted.isEmpty();
    if (twiceInOneList
        || (own && shared)
        || (!sharedSigned.isEmpty() && !sharedEncrypted.isEmpty())) {
      return null;
    }
    String ownList = "compound beacon " + compound.name() + "'s ";
    if (!ownSigned.isEmpty()) {
      return new Listed(ownSigned.get(0), ownList + "signed parts");
    }
    if (!sharedSigned.isEmpty()) {
      return new Listed(sharedSigned.get(0), SIGNED_PARTS);
    }
    if (!ownEncrypted.isEmpty()) {
      return new Listed(ownEncrypted.get(0), ownList + "encrypted parts");
    }
    if (!sharedEncrypted.isEmpty()) {
      return new Listed(sharedEncrypted.get(0), ENCRYPTED_PARTS);
    }
    return null;
  }

  private static <T> List<T> named(List<T> parts, Function<T, String> nameOf, String name) {
    List<T> found = new ArrayList<>(1);
    for (T part : parts) {
      if (nameOf.apply(part).equals(name)) {
        found.add(part);
      }
    }
    return found;
  }

  private static String partDifferences(Object passed, Object listed) {
    if (passed instanceof SignedPart && listed instanceof SignedPart) {
      return differences((SignedPart) passed, (SignedPart) listed);
    }
    if (passed instanceof EncryptedPart && listed instanceof EncryptedPart) {
      return differences((EncryptedPart) passed, (EncryptedPart) listed);
    }
    return "kind ("
        + passed.getClass().getSimpleName()
        + " vs "
        + listed.getClass().getSimpleName()
        + ")";
  }

  // The settings in which two beacons of one name differ.
  private static String differences(StandardBeacon passed, StandardBeacon listed) {
    List<String> fields = new ArrayList<>(3);
    addIf(passed.bitLength() != listed.bitLength(), "bitLength", fields);
    addIf(!passed.location().equals(listed.location()), "location", fields);
    addIf(!passed.style().equals(listed.style()), "style", fields);
    return String.join(", ", fields);
  }

  private static String differences(EncryptedPart passed, EncryptedPart listed) {
    List<String> fields = new ArrayList<>(2);
    addIf(!passed.beacon().equals(listed.beacon()), "beacon", fields);
    addIf(!passed.prefix().equals(listed.prefix()), "prefix", fields);
    return String.join(", ", fields);
  }

  private static String differences(SignedPart passed, SignedPart listed) {
    List<String> fields = new ArrayList<>(2);
    addIf(!passed.prefix().equals(listed.prefix()), "prefix", fields);
    addIf(!passed.location().equals(listed.location()), "location", fields);
    return String.join(", ", fields);
  }

  private static void addIf(boolean differs, String field, List<String> fields) {
    if (differs) {
      fields.add(field);
    }
  }

  private static InvalidConfigurationException mismatch(
      Supplier<String> referrer, Object passed, Object listed, String listName, String difference) {
    return InvalidConfigurationException.builder()
        .message(
            sentence(referrer)
                + " is given "
                + passed
                + ", but "
                + listName
                + " lists "
                + listed
                + "; they differ in "
                + difference
                + ". Pass the object listed in "
                + listName
                + ".")
        .build();
  }

  // The referrer as the start of a sentence.
  private static String sentence(Supplier<String> referrer) {
    String subject = referrer.get();
    return Character.toUpperCase(subject.charAt(0)) + subject.substring(1);
  }
}
