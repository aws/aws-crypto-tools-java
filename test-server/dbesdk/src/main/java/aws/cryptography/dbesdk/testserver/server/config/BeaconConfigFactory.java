package aws.cryptography.dbesdk.testserver.server.config;

import aws.cryptography.dbesdk.testserver.server.model.BeaconKeyStore;
import aws.cryptography.dbesdk.testserver.server.model.Constructor;
import aws.cryptography.dbesdk.testserver.server.model.ConstructorPart;
import aws.cryptography.dbesdk.testserver.server.model.GetPrefix;
import aws.cryptography.dbesdk.testserver.server.model.GetSegment;
import aws.cryptography.dbesdk.testserver.server.model.GetSegments;
import aws.cryptography.dbesdk.testserver.server.model.GetSubstring;
import aws.cryptography.dbesdk.testserver.server.model.GetSuffix;
import aws.cryptography.dbesdk.testserver.server.model.Insert;
import aws.cryptography.dbesdk.testserver.server.model.SearchConfig;
import aws.cryptography.dbesdk.testserver.server.model.SingleKeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconStyle;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructorPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.SignedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualField;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualTransform;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * Builds the native public {@link BeaconConfig} from the test server's modeled {@link SearchConfig},
 * so the library's own configuration checks run on it, as Dafny's do.
 *
 * <p>Scope: one beacon version over the single key store. Partition settings and the multi key
 * store are features the native library doesn't serve yet, so a configuration using them is
 * rejected.
 */
final class BeaconConfigFactory {

  private BeaconConfigFactory() {}

  static BeaconConfig create(SearchConfig search) {
    // ConfigToInfo.dfy Convert: the only version is 1, and it is the one written.
    if (search.getWriteVersion() == null || search.getWriteVersion() != 1) {
      throw new IllegalArgumentException("writeVersion must be '1'.");
    }
    if (search.getVersions().size() != 1) {
      throw new IllegalArgumentException("search config must be have exactly one version.");
    }
    aws.cryptography.dbesdk.testserver.server.model.BeaconVersion version = search.getVersions().get(0);
    if (version.getVersion() != 1) {
      throw new IllegalArgumentException("Version number in BeaconVersion must be '1'.");
    }

    Map<String, aws.cryptography.dbesdk.testserver.server.model.StandardBeacon> modeledByName = new HashMap<>();
    for (aws.cryptography.dbesdk.testserver.server.model.StandardBeacon modeled : version.getStandardBeacons()) {
      modeledByName.put(modeled.getName(), modeled);
    }
    Map<String, StandardBeacon> built = new HashMap<>();
    Map<String, StandardBeacon> standard = new LinkedHashMap<>();
    for (aws.cryptography.dbesdk.testserver.server.model.StandardBeacon modeled : version.getStandardBeacons()) {
      standard.put(modeled.getName(), standardBeacon(modeled.getName(), modeledByName, built, new HashSet<>()));
    }
    List<SignedPart> sharedSigned = signedParts(version.getSignedParts());
    List<EncryptedPart> sharedEncrypted = encryptedParts(version.getEncryptedParts(), standard);
    List<CompoundBeacon> compound = new ArrayList<>();
    for (aws.cryptography.dbesdk.testserver.server.model.CompoundBeacon modeled : version.getCompoundBeacons()) {
      compound.add(compoundBeacon(modeled, standard, sharedSigned, sharedEncrypted));
    }
    List<VirtualField> virtualFields = new ArrayList<>();
    for (aws.cryptography.dbesdk.testserver.server.model.VirtualField modeled : version.getVirtualFields()) {
      List<VirtualPart> parts = new ArrayList<>();
      for (aws.cryptography.dbesdk.testserver.server.model.VirtualPart part : modeled.getParts()) {
        List<VirtualTransform> transforms = new ArrayList<>();
        for (aws.cryptography.dbesdk.testserver.server.model.VirtualTransform transform : part.getTrans()) {
          transforms.add(transform(transform));
        }
        VirtualPart.Builder virtualPart = VirtualPart.builder().location(part.getLoc());
        if (part.hasTrans()) {
          virtualPart.transformations(transforms);
        }
        parts.add(virtualPart.build());
      }
      virtualFields.add(VirtualField.builder().name(modeled.getName()).parts(parts).build());
    }

    // A list the model leaves out stays unset, so the library's check that a set list isn't empty
    // sees what Dafny's model does.
    BeaconConfig.Builder config = BeaconConfig
      .builder()
      .standardBeacons(standard.values())
      .keyStore(keyStore(version.getKeyStore()))
      .keySource(keySource(version.getKeySource()));
    if (version.hasCompoundBeacons()) {
      config.compoundBeacons(compound);
    }
    if (version.hasVirtualFields()) {
      config.virtualFields(virtualFields);
    }
    if (version.hasSignedParts()) {
      config.signedParts(sharedSigned);
    }
    if (version.hasEncryptedParts()) {
      config.encryptedParts(sharedEncrypted);
    }
    if (version.getMaximumNumberOfPartitions() != null) {
      config.maximumNumberOfPartitions(version.getMaximumNumberOfPartitions());
    }
    if (version.getDefaultNumberOfPartitions() != null) {
      config.defaultNumberOfPartitions(version.getDefaultNumberOfPartitions());
    }
    return config.build();
  }

  // The model names the beacon a shared style shares; the public type takes the beacon, which must
  // equal the listed one, so the target is built first. A name the model doesn't list, the beacon
  // itself, or a beacon already being built (a share cycle) gets a stand-in of that name. The
  // library rejects each: conversion for an unlisted name, as Dafny does, and BeaconConfig.build()
  // for a self-share or a cycle, because the beacon shared with is itself shared.
  private static StandardBeacon standardBeacon(
    String name,
    Map<String, aws.cryptography.dbesdk.testserver.server.model.StandardBeacon> modeledByName,
    Map<String, StandardBeacon> built,
    Set<String> building
  ) {
    StandardBeacon done = built.get(name);
    if (done != null) {
      return done;
    }
    aws.cryptography.dbesdk.testserver.server.model.StandardBeacon modeled = modeledByName.get(name);
    building.add(name);
    StandardBeacon.Builder beacon = StandardBeacon.builder().name(name).bitLength(modeled.getLength());
    if (modeled.getNumberOfPartitions() != null) {
      beacon.numberOfPartitions(modeled.getNumberOfPartitions());
    }
    if (modeled.getLoc() != null) {
      beacon.location(modeled.getLoc());
    }
    aws.cryptography.dbesdk.testserver.server.model.BeaconStyle style = modeled.getStyle();
    if (style != null) {
      if (style.getPartOnly() != null) {
        beacon.style(BeaconStyle.partOnly());
      } else if (style.getAsSet() != null) {
        beacon.style(BeaconStyle.asSet());
      } else if (style.getShared() != null) {
        beacon.style(BeaconStyle.shared(target(style.getShared().getOther(), modeledByName, built, building)));
      } else if (style.getSharedSet() != null) {
        beacon.style(BeaconStyle.sharedSet(target(style.getSharedSet().getOther(), modeledByName, built, building)));
      }
    }
    StandardBeacon result = beacon.build();
    building.remove(name);
    built.put(name, result);
    return result;
  }

  private static StandardBeacon target(
    String name,
    Map<String, aws.cryptography.dbesdk.testserver.server.model.StandardBeacon> modeledByName,
    Map<String, StandardBeacon> built,
    Set<String> building
  ) {
    if (!modeledByName.containsKey(name) || building.contains(name)) {
      return standIn(name);
    }
    return standardBeacon(name, modeledByName, built, building);
  }

  private static StandardBeacon standIn(String name) {
    return StandardBeacon.builder().name(name).bitLength(1).build();
  }

  private static List<SignedPart> signedParts(List<aws.cryptography.dbesdk.testserver.server.model.SignedPart> modeled) {
    List<SignedPart> parts = new ArrayList<>(modeled.size());
    for (aws.cryptography.dbesdk.testserver.server.model.SignedPart part : modeled) {
      SignedPart.Builder signed = SignedPart.builder().name(part.getName()).prefix(part.getPrefix());
      if (part.getLoc() != null) {
        signed.location(part.getLoc());
      }
      parts.add(signed.build());
    }
    return parts;
  }

  // The model names an encrypted part's beacon; the public type takes the listed beacon. A name
  // that is not a configured standard beacon gets a stand-in beacon of that name, which the library
  // rejects as Dafny does ("... refers to standard beacon X which is not configured.").
  private static List<EncryptedPart> encryptedParts(
    List<aws.cryptography.dbesdk.testserver.server.model.EncryptedPart> modeled,
    Map<String, StandardBeacon> standard
  ) {
    List<EncryptedPart> parts = new ArrayList<>(modeled.size());
    for (aws.cryptography.dbesdk.testserver.server.model.EncryptedPart part : modeled) {
      StandardBeacon beacon = standard.get(part.getName());
      if (beacon == null) {
        beacon = standIn(part.getName());
      }
      parts.add(EncryptedPart.builder().beacon(beacon).prefix(part.getPrefix()).build());
    }
    return parts;
  }

  private static CompoundBeacon compoundBeacon(
    aws.cryptography.dbesdk.testserver.server.model.CompoundBeacon modeled,
    Map<String, StandardBeacon> standard,
    List<SignedPart> sharedSigned,
    List<EncryptedPart> sharedEncrypted
  ) {
    List<SignedPart> signed = signedParts(modeled.getSigned());
    List<EncryptedPart> encrypted = encryptedParts(modeled.getEncrypted(), standard);
    CompoundBeacon.Builder beacon = CompoundBeacon
      .builder()
      .name(modeled.getName())
      .separator(singleChar(modeled.getSplit()));
    if (modeled.hasSigned()) {
      beacon.signed(signed);
    }
    if (modeled.hasEncrypted()) {
      beacon.encrypted(encrypted);
    }
    if (modeled.hasConstructors()) {
      List<CompoundBeaconConstructor> constructors = new ArrayList<>();
      for (Constructor constructor : modeled.getConstructors()) {
        List<CompoundBeaconConstructorPart> parts = new ArrayList<>();
        for (ConstructorPart part : constructor.getParts()) {
          parts.add(constructorPart(part, signed, encrypted, sharedSigned, sharedEncrypted));
        }
        constructors.add(CompoundBeaconConstructor.of(parts));
      }
      beacon.constructors(constructors);
    }
    return beacon.build();
  }

  // The model names a constructor's part; the public type takes the listed part, found in the
  // order the library searches. A name that is no part gets a stand-in signed part of that name,
  // which the library rejects as Dafny does ("Constructor refers to part name X but there is no
  // part by that name.").
  private static CompoundBeaconConstructorPart constructorPart(
    ConstructorPart modeled,
    List<SignedPart> signed,
    List<EncryptedPart> encrypted,
    List<SignedPart> sharedSigned,
    List<EncryptedPart> sharedEncrypted
  ) {
    String name = modeled.getName();
    for (List<SignedPart> parts : List.of(signed, sharedSigned)) {
      for (SignedPart part : parts) {
        if (part.name().equals(name)) {
          return modeled.isRequired()
            ? CompoundBeaconConstructorPart.required(part)
            : CompoundBeaconConstructorPart.optional(part);
        }
      }
    }
    for (List<EncryptedPart> parts : List.of(encrypted, sharedEncrypted)) {
      for (EncryptedPart part : parts) {
        if (part.beacon().name().equals(name)) {
          return modeled.isRequired()
            ? CompoundBeaconConstructorPart.required(part)
            : CompoundBeaconConstructorPart.optional(part);
        }
      }
    }
    SignedPart standIn = SignedPart.builder().name(name).prefix("?").build();
    return modeled.isRequired()
      ? CompoundBeaconConstructorPart.required(standIn)
      : CompoundBeaconConstructorPart.optional(standIn);
  }

  private static VirtualTransform transform(aws.cryptography.dbesdk.testserver.server.model.VirtualTransform modeled) {
    if (modeled.getUpper() != null) {
      return VirtualTransform.upper();
    }
    if (modeled.getLower() != null) {
      return VirtualTransform.lower();
    }
    Insert insert = modeled.getInsert();
    if (insert != null) {
      return VirtualTransform.insert(insert.getLiteral());
    }
    GetPrefix prefix = modeled.getPrefix();
    if (prefix != null) {
      return VirtualTransform.prefix(prefix.getLength());
    }
    GetSuffix suffix = modeled.getSuffix();
    if (suffix != null) {
      return VirtualTransform.suffix(suffix.getLength());
    }
    GetSubstring substring = modeled.getSubstring();
    if (substring != null) {
      return VirtualTransform.substring(substring.getLow(), substring.getHigh());
    }
    GetSegment segment = modeled.getSegment();
    if (segment != null) {
      return VirtualTransform.segment(singleChar(segment.getSplit()), segment.getIndex());
    }
    GetSegments segments = modeled.getSegments();
    if (segments != null) {
      return VirtualTransform.segments(singleChar(segments.getSplit()), segments.getLow(), segments.getHigh());
    }
    throw new UnsupportedOperationException("Unknown virtual transform: " + modeled);
  }

  // The model's split is a one-character string (smithy @length(1, 1)); the public type is a char.
  private static char singleChar(String split) {
    if (split.length() != 1) {
      throw new IllegalArgumentException("A split character must be exactly one character, got '" + split + "'.");
    }
    return split.charAt(0);
  }

  private static BeaconKeySource keySource(aws.cryptography.dbesdk.testserver.server.model.BeaconKeySource modeled) {
    SingleKeyStore single = modeled.getSingle();
    if (single == null) {
      throw new UnsupportedOperationException("The native test server supports only the single beacon key source.");
    }
    return BeaconKeySource
      .singleBeaconKey(single.getKeyId())
      .cacheTtl(Duration.ofSeconds(single.getCacheTtlSeconds()))
      .build();
  }

  private static DynamoDbKeyStore keyStore(BeaconKeyStore store) {
    Region region = Region.of(resolveRegion());
    return DynamoDbKeyStore
      .builder()
      .ddbTableName(store.getDdbTableName())
      .logicalKeyStoreName(store.getLogicalKeyStoreName())
      .kmsConfiguration(KmsConfiguration.kmsKeyArn(store.getKmsKeyArn()))
      .ddbClient(DynamoDbClient.builder().region(region).build())
      .kmsClient(KmsClient.builder().region(region).build())
      .build();
  }

  private static String resolveRegion() {
    String region = System.getProperty("aws.region");
    if (isBlank(region)) {
      region = System.getenv("AWS_REGION");
    }
    if (isBlank(region)) {
      region = System.getenv("AWS_DEFAULT_REGION");
    }
    return isBlank(region) ? "us-west-2" : region.trim();
  }

  private static boolean isBlank(String value) {
    return value == null || value.trim().isEmpty();
  }
}
