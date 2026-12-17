// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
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
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualField;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.MplBeaconKeyMaterials;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * Checks a table's {@link BeaconConfig} against its schema and builds the beacons the transforms
 * compute (ConfigToInfo.dfy, and the signed beacon actions of the transforms' Index.dfy). The
 * checks run in Dafny's order, so the first failure is the one Dafny reports; each is an {@link
 * InvalidConfigurationException}.
 */
public final class BeaconConfigConverter {

  /**
   * The beacons for one table and where their keys come from; {@code beaconKeyField} is present
   * when each tenant has its own beacon key.
   */
  public static final class SearchBeacons {
    private final BeaconVersion beaconVersion;
    private final BeaconKeyProvider keyProvider;
    private final Optional<BeaconKeyField> beaconKeyField;

    public SearchBeacons(
        BeaconVersion beaconVersion,
        BeaconKeyProvider keyProvider,
        Optional<BeaconKeyField> beaconKeyField) {
      this.beaconVersion = beaconVersion;
      this.keyProvider = keyProvider;
      this.beaconKeyField = beaconKeyField;
    }

    public BeaconVersion beaconVersion() {
      return beaconVersion;
    }

    public BeaconKeyProvider keyProvider() {
      return keyProvider;
    }

    public Optional<BeaconKeyField> beaconKeyField() {
      return beaconKeyField;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof SearchBeacons)) {
        return false;
      }
      SearchBeacons that = (SearchBeacons) other;
      return Objects.equals(beaconVersion, that.beaconVersion)
          && Objects.equals(keyProvider, that.keyProvider)
          && Objects.equals(beaconKeyField, that.beaconKeyField);
    }

    @Override
    public int hashCode() {
      return Objects.hash(beaconVersion, keyProvider, beaconKeyField);
    }

    @Override
    public String toString() {
      return "SearchBeacons[beaconVersion="
          + beaconVersion
          + ", keyProvider="
          + keyProvider
          + ", beaconKeyField="
          + beaconKeyField
          + "]";
    }
  }

  /**
   * The attribute a multi-tenant Query or Scan names its tenant's beacon key ID in, and whether a
   * write keeps it in the item (ConfigToInfo.dfy {@code ShouldDeleteKeyField}): it does when the
   * schema signs it.
   */
  public static final class BeaconKeyField {
    private final String name;
    private final boolean written;

    public BeaconKeyField(String name, boolean written) {
      this.name = name;
      this.written = written;
    }

    public String name() {
      return name;
    }

    public boolean written() {
      return written;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof BeaconKeyField)) {
        return false;
      }
      BeaconKeyField that = (BeaconKeyField) other;
      return Objects.equals(name, that.name) && written == that.written;
    }

    @Override
    public int hashCode() {
      return Objects.hash(name, written);
    }

    @Override
    public String toString() {
      return "BeaconKeyField[name=" + name + ", written=" + written + "]";
    }
  }

  private static final String RESERVED_PREFIX = "aws_dbe_";
  private static final String GLOBAL_PARTS = "Global Parts List";
  // MakeKeySource: the cache a table gets when none is configured.
  private static final int SINGLE_KEY_CACHE_ENTRIES = 1;
  private static final int MULTIPLE_KEYS_CACHE_ENTRIES = 1000;
  private static final int MAX_ATTRIBUTE_NAME_LENGTH = 65535;

  private final Map<String, CryptoAction> actions;
  private final Set<String> allowedUnsigned = new HashSet<>();
  private final Optional<String> unsignedPrefix;

  private BeaconConfigConverter(ItemEncryptionSchema schema) {
    this.actions = schema.attributeActionsOnEncrypt();
    actions.forEach(
        (name, action) -> {
          if (action == CryptoAction.DO_NOTHING) {
            allowedUnsigned.add(name);
          }
        });
    this.unsignedPrefix = schema.doNothingPrefix();
  }

  /**
   * The table's beacons; empty when it has no beacon configuration. Reads the key store's logical
   * name once.
   *
   * @throws InvalidConfigurationException if the beacon configuration doesn't fit the schema
   */
  public static Optional<SearchBeacons> convert(DynamoDbTableEncryptionConfig table) {
    if (!table.beaconConfig().isPresent()) {
      return Optional.empty();
    }
    BeaconConfig config = table.beaconConfig().get();
    BeaconConfigConverter converter = new BeaconConfigConverter(table.schema());
    BeaconKeyProvider keys = keyProvider(config);
    Optional<BeaconKeyField> beaconKeyField =
        config.keySource().beaconKeyFieldName().map(converter::beaconKeyField);
    return Optional.of(
        new SearchBeacons(converter.beaconVersion(config, beaconKeyField), keys, beaconKeyField));
  }

  /**
   * The table's beacons, checked as {@link #convert} checks them, without their key source: the key
   * store is not called and no cache is made. Empty when the table has no beacon configuration.
   *
   * @throws InvalidConfigurationException if the beacon configuration doesn't fit the schema
   */
  public static Optional<BeaconVersion> beaconVersion(DynamoDbTableEncryptionConfig table) {
    if (!table.beaconConfig().isPresent()) {
      return Optional.empty();
    }
    BeaconConfig config = table.beaconConfig().get();
    BeaconConfigConverter converter = new BeaconConfigConverter(table.schema());
    Optional<BeaconKeyField> beaconKeyField =
        config.keySource().beaconKeyFieldName().map(converter::beaconKeyField);
    return Optional.of(converter.beaconVersion(config, beaconKeyField));
  }

  /**
   * The schema the table's item encryptor uses: the configured schema with each signed beacon added
   * as {@code SIGN_ONLY}. Call it after {@link #convert} accepted the table: that rejects a signed
   * beacon named like a configured or unsigned attribute, which Index.dfy checks again here.
   */
  public static ItemEncryptionSchema itemEncryptionSchema(DynamoDbTableEncryptionConfig table) {
    ItemEncryptionSchema schema = table.schema();
    List<String> signedBeacons =
        table
            .beaconConfig()
            .map(BeaconConfigConverter::signedBeaconNames)
            .orElse(Collections.emptyList());
    if (signedBeacons.isEmpty()) {
      return schema;
    }
    ItemEncryptionSchema.Builder withSignedBeacons =
        ItemEncryptionSchema.builder().partitionKeyName(schema.partitionKeyName());
    schema.sortKeyName().ifPresent(withSignedBeacons::sortKeyName);
    schema.doNothingPrefix().ifPresent(withSignedBeacons::doNothingPrefix);
    schema
        .attributeActionsOnEncrypt()
        .forEach(
            (name, action) -> {
              switch (action) {
                case ENCRYPT_AND_SIGN:
                  withSignedBeacons.encryptAndSign(name);
                  break;
                case SIGN_ONLY:
                  withSignedBeacons.signOnly(name);
                  break;
                case SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT:
                  withSignedBeacons.signAndIncludeInEncryptionContext(name);
                  break;
                case DO_NOTHING:
                  withSignedBeacons.doNothing(name);
                  break;
              }
            });
    return withSignedBeacons.signOnly(signedBeacons).build();
  }

  // A compound beacon with no encrypted part is signed. Its encrypted parts are its own and the
  // shared ones its constructors name.
  private static List<String> signedBeaconNames(BeaconConfig config) {
    Set<String> sharedEncrypted = new HashSet<>();
    for (EncryptedPart part : config.encryptedParts()) {
      sharedEncrypted.add(part.beacon().name());
    }
    List<String> names = new ArrayList<>();
    for (CompoundBeacon beacon : config.compoundBeacons()) {
      if (beacon.encrypted().isEmpty() && !namesAny(beacon.constructors(), sharedEncrypted)) {
        names.add(beacon.name());
      }
    }
    return names;
  }

  private static boolean namesAny(
      List<CompoundBeaconConstructor> constructors, Set<String> partNames) {
    for (CompoundBeaconConstructor constructor : constructors) {
      for (CompoundBeaconConstructorPart part : constructor.parts()) {
        if (partNames.contains(part.name())) {
          return true;
        }
      }
    }
    return false;
  }

  // --- key source (MakeKeySource) --------------------------------------

  private static BeaconKeyProvider keyProvider(BeaconConfig config) {
    BeaconKeySource source = config.keySource();
    MplBeaconKeyMaterials materials =
        MplBeaconKeyMaterials.create(
            config.keyStore(),
            source.cache().orElse(null),
            source.beaconKeyId().isPresent()
                ? SINGLE_KEY_CACHE_ENTRIES
                : MULTIPLE_KEYS_CACHE_ENTRIES);
    byte[] partitionId =
        source
            .partitionId()
            .map(id -> id.getBytes(StandardCharsets.UTF_8))
            .orElseGet(BeaconConfigConverter::randomUuidBytes);
    byte[] logicalKeyStoreName =
        MplBeaconKeyMaterials.logicalKeyStoreName(config.keyStore())
            .getBytes(StandardCharsets.UTF_8);
    List<String> standardBeaconNames = new ArrayList<>();
    for (StandardBeacon beacon : config.standardBeacons()) {
      standardBeaconNames.add(beacon.name());
    }
    KeyStoreBeaconKeyProvider.KeyLocation location =
        source
            .beaconKeyId()
            .<KeyStoreBeaconKeyProvider.KeyLocation>map(
                KeyStoreBeaconKeyProvider.KeyLocation.Single::new)
            .orElseGet(KeyStoreBeaconKeyProvider.KeyLocation.Multi::new);
    return new KeyStoreBeaconKeyProvider(
        location,
        standardBeaconNames,
        new KeyStoreBeaconKeyProvider.Context(
            materials,
            source.cacheTtl().getSeconds(),
            partitionId,
            logicalKeyStoreName,
            Clock.systemUTC()));
  }

  // ConfigToInfo.dfy ShouldDeleteKeyField: a field the schema doesn't sign is removed from written
  // items; an encrypted one can't name a key, because a query compares it as plaintext.
  private BeaconKeyField beaconKeyField(String name) {
    CryptoAction action = actions.get(name);
    if (action == CryptoAction.ENCRYPT_AND_SIGN) {
      throw invalid(
          "Beacon key field name "
              + name
              + " is configured as ENCRYPT_AND_SIGN which is not allowed.");
    }
    return new BeaconKeyField(
        name,
        action == CryptoAction.SIGN_ONLY
            || action == CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT);
  }

  // With no partition ID configured, cache entries are namespaced by a random one, so this table
  // shares no entries with another user of the same cache.
  private static byte[] randomUuidBytes() {
    UUID uuid = UUID.randomUUID();
    return ByteBuffer.allocate(16)
        .putLong(uuid.getMostSignificantBits())
        .putLong(uuid.getLeastSignificantBits())
        .array();
  }

  // --- beacons (ConvertVersionWithSource) ------------------------------

  private BeaconVersion beaconVersion(
      BeaconConfig config, Optional<BeaconKeyField> beaconKeyField) {
    Map<String, VirtualFieldEvaluator> virtualFields = virtualFields(config.virtualFields());
    Map<String, Beacon> beacons = new LinkedHashMap<>();
    Map<String, StandardBeaconHasher> standard = standardBeacons(config, virtualFields, beacons);
    PartList sharedSigned = signedParts(config.signedParts(), GLOBAL_PARTS);
    PartList sharedEncrypted = encryptedParts(config.encryptedParts(), standard, GLOBAL_PARTS);
    for (CompoundBeacon beacon : config.compoundBeacons()) {
      CompoundBeaconAssembler compound =
          compoundBeacon(beacon, virtualFields, beacons, standard, sharedSigned, sharedEncrypted);
      beacons.put(beacon.name(), new Beacon.Compound(compound));
    }
    checkBeacons(beacons);
    if (beaconKeyField.isPresent()) {
      String name = beaconKeyField.get().name();
      if (beacons.containsKey(name)) {
        throw invalid(
            "A beacon key field name of "
                + name
                + " was configured, but there's also a beacon of that name.");
      }
      if (virtualFields.containsKey(name)) {
        throw invalid(
            "A beacon key field name of "
                + name
                + " was configured, but there's also a virtual field of that name.");
      }
    }
    Set<String> encryptedFields = new HashSet<>();
    actions.forEach(
        (name, action) -> {
          if (action == CryptoAction.ENCRYPT_AND_SIGN) {
            encryptedFields.add(name);
          }
        });
    return BeaconVersion.create(new ArrayList<>(beacons.values()), virtualFields, encryptedFields);
  }

  // AddVirtualFields
  private Map<String, VirtualFieldEvaluator> virtualFields(List<VirtualField> configured) {
    Map<String, VirtualFieldEvaluator> fields = new LinkedHashMap<>();
    Map<String, Set<TerminalLocation>> locations = new LinkedHashMap<>();
    for (VirtualField field : configured) {
      String name = field.name();
      if (fields.containsKey(name)) {
        throw invalid("Duplicate VirtualField name : " + name);
      }
      checkVirtualFieldName(name);
      List<VirtualFieldEvaluator.Part> parts = new ArrayList<>();
      Set<TerminalLocation> fieldLocations = new LinkedHashSet<>();
      for (VirtualPart part : field.parts()) {
        TerminalLocation location = TerminalLocation.make(part.location());
        parts.add(new VirtualFieldEvaluator.Part(location, part.transformations()));
        fieldLocations.add(location);
      }
      for (TerminalLocation location : fieldLocations) {
        if (!isSigned(location)) {
          throw invalid("VirtualField " + name + " must be defined on signed fields.");
        }
      }
      Optional<String> sameLocations = fieldWithLocations(locations, fieldLocations);
      if (sameLocations.isPresent()) {
        throw invalid(
            "Virtual field "
                + name
                + " is defined on the same locations as "
                + sameLocations.get()
                + ".");
      }
      fields.put(name, VirtualFieldEvaluator.create(name, parts));
      locations.put(name, fieldLocations);
    }
    return fields;
  }

  // AddStandardBeacons
  private Map<String, StandardBeaconHasher> standardBeacons(
      BeaconConfig config,
      Map<String, VirtualFieldEvaluator> virtualFields,
      Map<String, Beacon> beacons) {
    int maximumPartitions = config.maximumNumberOfPartitions();
    int defaultPartitions = config.defaultNumberOfPartitions();
    Map<String, Set<TerminalLocation>> virtualLocations = virtualFieldLocations(virtualFields);
    Map<String, StandardBeaconHasher> standard = new LinkedHashMap<>();
    for (StandardBeacon beacon : config.standardBeacons()) {
      String name = beacon.name();
      if (beacons.containsKey(name)) {
        throw invalid("Duplicate StandardBeacon name : " + name);
      }
      checkBeaconName(name, "StandardBeacon", false);
      int partitions = partitionCount(beacon, maximumPartitions, defaultPartitions);
      Optional<BeaconStyle> style = beacon.style();
      StandardBeaconHasher hasher =
          StandardBeaconHasher.create(
              name,
              beacon.bitLength(),
              beacon.location(),
              style.map(BeaconStyle::isAsSet).orElse(false),
              partitions,
              style.flatMap(BeaconStyle::sharedWith).map(StandardBeacon::name).orElse(null),
              style.map(BeaconStyle::isPartOnly).orElse(false));
      if (!isEncrypted(hasher.location(), virtualFields)) {
        throw invalid("StandardBeacon " + name + " not defined on an encrypted field.");
      }
      for (StandardBeaconHasher other : standard.values()) {
        if (other.location().equals(hasher.location())) {
          throw invalid(
              "Beacon "
                  + name
                  + " is defined on location "
                  + beacon.location()
                  + ", but beacon "
                  + other.name()
                  + " is already defined on that location.");
        }
      }
      Optional<String> field =
          fieldWithLocations(virtualLocations, Collections.singleton(hasher.location()));
      if (field.isPresent()) {
        throw invalid(
            "Beacon "
                + name
                + " is defined on location "
                + beacon.location()
                + ", but virtual field "
                + field.get()
                + " is already defined on that single location.");
      }
      standard.put(name, hasher);
      beacons.put(name, new Beacon.Standard(hasher));
    }
    return standard;
  }

  // GetPartitionCount
  private static int partitionCount(
      StandardBeacon beacon, int maximumPartitions, int defaultPartitions) {
    OptionalInt configured = beacon.numberOfPartitions();
    if (!configured.isPresent()) {
      return defaultPartitions;
    }
    int partitions = configured.getAsInt();
    if (partitions >= maximumPartitions) {
      throw invalid(
          "Constrained numberOfPartitions for "
              + beacon.name()
              + " is "
              + partitions
              + " but it must be less than the maximumNumberOfPartitions "
              + maximumPartitions);
    }
    return partitions;
  }

  // GetSignedParts
  private PartList signedParts(List<SignedPart> configured, String listName) {
    PartList parts = new PartList();
    for (SignedPart part : configured) {
      // Without a location the part reads the attribute of its name, which is not parsed as a
      // path (ConfigToInfo GetLoc).
      TerminalLocation location =
          part.location()
              .map(TerminalLocation::make)
              .orElseGet(() -> TerminalLocation.ofKey(part.name()));
      if (!isSignOnly(location)) {
        throw invalid(
            "Signed Part "
                + part.name()
                + " is built from "
                + part.location().orElse(part.name())
                + " which is not SIGN_ONLY.");
      }
      parts.add(new BeaconPart.Signed(part.prefix(), part.name(), location), listName);
    }
    return parts;
  }

  // GetEncryptedParts
  private static PartList encryptedParts(
      List<EncryptedPart> configured, Map<String, StandardBeaconHasher> standard, String listName) {
    PartList parts = new PartList();
    for (EncryptedPart part : configured) {
      String name = part.beacon().name();
      StandardBeaconHasher beacon = standard.get(name);
      if (beacon == null) {
        throw invalid(
            listName
                + " refers to standard beacon "
                + name
                + " which is not configured. List the beacon in BeaconConfig.standardBeacons too.");
      }
      if (beacon.isAsSet()) {
        throw invalid(
            listName
                + " uses "
                + name
                + " which is an AsSet beacon, and therefore cannot be used in a Compound Beacon.");
      }
      parts.add(new BeaconPart.Encrypted(part.prefix(), beacon), listName);
    }
    return parts;
  }

  // CreateCompoundBeacon
  private CompoundBeaconAssembler compoundBeacon(
      CompoundBeacon beacon,
      Map<String, VirtualFieldEvaluator> virtualFields,
      Map<String, Beacon> beacons,
      Map<String, StandardBeaconHasher> standard,
      PartList sharedSigned,
      PartList sharedEncrypted) {
    String name = beacon.name();
    PartList shared =
        sharedSigned.combine(
            sharedEncrypted, "Global Signed Parts List", "Global Encrypted Parts List");
    for (SignedPart part : beacon.signed()) {
      checkNotShared("signed", part.name(), part.prefix(), shared, name);
    }
    for (EncryptedPart part : beacon.encrypted()) {
      checkNotShared("encrypted", part.beacon().name(), part.prefix(), shared, name);
    }
    PartList signed =
        signedParts(beacon.signed(), name)
            .combine(namedShared(beacon.constructors(), sharedSigned), name, GLOBAL_PARTS);
    PartList encrypted =
        encryptedParts(beacon.encrypted(), standard, "Compound beacon " + name)
            .combine(namedShared(beacon.constructors(), sharedEncrypted), name, GLOBAL_PARTS);

    if (beacons.containsKey(name)) {
      throw invalid("Duplicate CompoundBeacon name : " + name);
    }
    if (beacon.constructors().isEmpty()
        && beacon.signed().isEmpty()
        && beacon.encrypted().isEmpty()) {
      throw invalid(
          "Compound beacon "
              + name
              + " defines no constructors, and also no local parts. Cannot make a default constructor from global parts.");
    }
    List<BeaconPart> allParts = new ArrayList<>(signed.parts);
    allParts.addAll(encrypted.parts);
    boolean isSignedBeacon = encrypted.parts.isEmpty();
    checkBeaconName(name, "CompoundBeacon", isSignedBeacon);
    if (allParts.isEmpty()) {
      throw invalid("For beacon " + name + " no parts were supplied.");
    }
    List<List<CompoundBeaconAssembler.ConstructorPart>> constructors =
        constructors(beacon, allParts);
    String beaconName = isSignedBeacon ? name : BeaconVersion.BEACON_PREFIX + name;
    if (beaconName.isEmpty() || beaconName.length() > MAX_ATTRIBUTE_NAME_LENGTH) {
      throw invalid(beaconName + " is not a valid attribute name.");
    }
    return CompoundBeaconAssembler.create(name, beacon.separator(), allParts, constructors);
  }

  private static void checkNotShared(
      String kind, String partName, String prefix, PartList shared, String beacon) {
    if (shared.names.contains(partName)) {
      throw invalid(
          "Compound beacon "
              + beacon
              + " defines "
              + kind
              + " part "
              + partName
              + " which is already defined as a global part.");
    }
    if (shared.prefixes.contains(prefix)) {
      throw invalid(
          "Compound beacon "
              + beacon
              + " defines "
              + kind
              + " part "
              + partName
              + " with prefix "
              + prefix
              + " which is already defined as the prefix of a global part.");
    }
  }

  // GetGlobalParts: every shared part a constructor names, in the order the constructors name
  // them. A part named twice, even by two constructors, is a duplicate, as in Dafny.
  private static PartList namedShared(
      List<CompoundBeaconConstructor> constructors, PartList shared) {
    PartList named = new PartList();
    for (CompoundBeaconConstructor constructor : constructors) {
      for (CompoundBeaconConstructorPart part : constructor.parts()) {
        for (BeaconPart candidate : shared.parts) {
          if (candidate.name().equals(part.name())) {
            named.add(candidate, GLOBAL_PARTS);
            break;
          }
        }
      }
    }
    return named;
  }

  // AddConstructors: no constructors means one of every part, all required.
  private static List<List<CompoundBeaconAssembler.ConstructorPart>> constructors(
      CompoundBeacon beacon, List<BeaconPart> parts) {
    List<List<CompoundBeaconAssembler.ConstructorPart>> constructors = new ArrayList<>();
    if (beacon.constructors().isEmpty()) {
      List<CompoundBeaconAssembler.ConstructorPart> all = new ArrayList<>();
      for (BeaconPart part : parts) {
        all.add(new CompoundBeaconAssembler.ConstructorPart(part, true));
      }
      constructors.add(all);
      return constructors;
    }
    List<Set<String>> requiredSets = new ArrayList<>();
    for (CompoundBeaconConstructor constructor : beacon.constructors()) {
      List<CompoundBeaconAssembler.ConstructorPart> resolved = new ArrayList<>();
      Set<String> required = new TreeSet<>();
      for (CompoundBeaconConstructorPart part : constructor.parts()) {
        if (part.isRequired()) {
          required.add(part.name());
        }
      }
      if (required.isEmpty()) {
        throw invalid("A Constructor for beacon " + beacon.name() + " lacks any required parts");
      }
      for (CompoundBeaconConstructorPart part : constructor.parts()) {
        BeaconPart found = null;
        for (BeaconPart candidate : parts) {
          if (candidate.name().equals(part.name())) {
            found = candidate;
            break;
          }
        }
        if (found == null) {
          throw invalid(
              "Constructor refers to part name "
                  + part.name()
                  + " but there is no part by that name.");
        }
        resolved.add(new CompoundBeaconAssembler.ConstructorPart(found, part.isRequired()));
      }
      if (requiredSets.contains(required)) {
        throw invalid(
            "Multiple constructors for "
                + beacon.name()
                + " have the same set of required parts : "
                + String.join(", ", requiredNames(constructor)));
      }
      requiredSets.add(required);
      constructors.add(resolved);
    }
    return constructors;
  }

  private static List<String> requiredNames(CompoundBeaconConstructor constructor) {
    List<String> names = new ArrayList<>();
    for (CompoundBeaconConstructorPart part : constructor.parts()) {
      if (part.isRequired()) {
        names.add(part.name());
      }
    }
    return names;
  }

  // CheckBeacons, over the beacon names in sorted order as Dafny visits them.
  private static void checkBeacons(Map<String, Beacon> beacons) {
    for (String name : new TreeSet<>(beacons.keySet())) {
      Beacon configured = beacons.get(name);
      if (!(configured instanceof Beacon.Standard)) {
        continue;
      }
      StandardBeaconHasher beacon = ((Beacon.Standard) configured).beacon();
      if (beacon.isPartOnly() && !usedInCompound(name, beacons)) {
        throw invalid("PartOnly beacon " + name + " MUST be used in a compound beacon.");
      }
      if (beacon.isShared()) {
        checkShare(name, beacon, beacon.keyName(), beacons);
      }
    }
  }

  private static boolean usedInCompound(String name, Map<String, Beacon> beacons) {
    for (Beacon beacon : beacons.values()) {
      if (beacon instanceof Beacon.Compound && ((Beacon.Compound) beacon).beacon().hasPart(name)) {
        return true;
      }
    }
    return false;
  }

  // IsValidShare
  private static void checkShare(
      String name, StandardBeaconHasher beacon, String share, Map<String, Beacon> beacons) {
    Beacon target = beacons.get(share);
    if (target == null) {
      throw invalid(
          "Beacon "
              + name
              + " is shared to "
              + share
              + " which is not defined. List the beacon in BeaconConfig.standardBeacons too.");
    }
    if (!(target instanceof Beacon.Standard)) {
      throw invalid(
          "Beacon " + name + " is shared to " + share + " but " + share + " is a compound beacon.");
    }
    Beacon.Standard other = (Beacon.Standard) target;
    if (other.beacon().isShared()) {
      throw share.equals(name)
          ? invalid("Beacon " + name + " is shared to itself.")
          : invalid(
              "Beacon "
                  + name
                  + " is shared to "
                  + share
                  + " which is in turn shared to "
                  + other.beacon().keyName()
                  + ". Share chains are not allowed.");
    }
    if (other.beacon().bitLength() != beacon.bitLength()) {
      throw invalid(
          "Beacon "
              + name
              + " is shared to "
              + share
              + " but "
              + name
              + " has length "
              + beacon.bitLength()
              + " and "
              + share
              + " has length "
              + other.beacon().bitLength()
              + ".");
    }
  }

  // --- attribute checks ------------------------------------------------

  // BeaconNameAllowed
  private void checkBeaconName(String name, String context, boolean isSignedBeacon) {
    CryptoAction action = actions.get(name);
    if (action != null && action != CryptoAction.ENCRYPT_AND_SIGN) {
      throw invalid(
          name
              + " not allowed as a "
              + context
              + " because it is already an unencrypted attribute.");
    }
    if (isSignedBeacon && action != null) {
      throw invalid(
          name
              + " not allowed as a "
              + context
              + " because a fully signed beacon cannot have the same name as an existing attribute.");
    }
    checkUnsignedNames(name, "a " + context);
  }

  // VirtualFieldNameAllowed
  private void checkVirtualFieldName(String name) {
    if (actions.containsKey(name)) {
      throw invalid(
          name + " not allowed as a Virtual Field because it is already a configured attribute.");
    }
    checkUnsignedNames(name, "a Virtual Field");
  }

  private void checkUnsignedNames(String name, String what) {
    if (allowedUnsigned.contains(name)) {
      throw invalid(
          name
              + " not allowed as "
              + what
              + " because it is already an allowed unauthenticated attribute.");
    }
    if (unsignedPrefix.filter(name::startsWith).isPresent()) {
      throw invalid(
          name
              + " not allowed as "
              + what
              + " because it begins with the allowed unauthenticated prefix.");
    }
    if (name.startsWith(RESERVED_PREFIX)) {
      throw invalid(
          name + " not allowed as " + what + " because it begins with the reserved prefix.");
    }
  }

  private boolean isSigned(TerminalLocation location) {
    CryptoAction action = actions.get(location.rootKey());
    return action != null && action != CryptoAction.DO_NOTHING;
  }

  private boolean isSignOnly(TerminalLocation location) {
    CryptoAction action = actions.get(location.rootKey());
    return action == CryptoAction.SIGN_ONLY
        || action == CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT;
  }

  // IsEncryptedV: the location is encrypted, or names a virtual field over an encrypted location.
  private boolean isEncrypted(
      TerminalLocation location, Map<String, VirtualFieldEvaluator> virtualFields) {
    if (actions.get(location.rootKey()) == CryptoAction.ENCRYPT_AND_SIGN) {
      return true;
    }
    VirtualFieldEvaluator field = virtualFields.get(location.rootKey());
    if (field == null) {
      return false;
    }
    for (VirtualFieldEvaluator.Part part : field.parts()) {
      if (actions.get(part.location().rootKey()) == CryptoAction.ENCRYPT_AND_SIGN) {
        return true;
      }
    }
    return false;
  }

  private static Map<String, Set<TerminalLocation>> virtualFieldLocations(
      Map<String, VirtualFieldEvaluator> virtualFields) {
    Map<String, Set<TerminalLocation>> locations = new LinkedHashMap<>();
    virtualFields.forEach(
        (name, field) -> {
          Set<TerminalLocation> fieldLocations = new HashSet<>();
          for (VirtualFieldEvaluator.Part part : field.parts()) {
            fieldLocations.add(part.location());
          }
          locations.put(name, fieldLocations);
        });
    return locations;
  }

  // FindVirtualFieldWithThisLocation: of several matches, Dafny reports the first in sorted order.
  private static Optional<String> fieldWithLocations(
      Map<String, Set<TerminalLocation>> fields, Set<TerminalLocation> locations) {
    TreeSet<String> matches = new TreeSet<>();
    fields.forEach(
        (name, fieldLocations) -> {
          if (fieldLocations.equals(locations)) {
            matches.add(name);
          }
        });
    return matches.isEmpty() ? Optional.empty() : Optional.of(matches.first());
  }

  private static InvalidConfigurationException invalid(String message) {
    return InvalidConfigurationException.builder().message(message).build();
  }

  // ConfigToInfo PartSet: parts in order, with no two sharing a name or a prefix.
  private static final class PartList {

    private final List<BeaconPart> parts = new ArrayList<>();
    private final Set<String> names = new HashSet<>();
    private final Set<String> prefixes = new HashSet<>();

    void add(BeaconPart part, String listName) {
      if (names.contains(part.name())) {
        throw invalid("Duplicate part name " + part.name() + " in " + listName + ".");
      }
      if (prefixes.contains(part.prefix())) {
        throw invalid("Duplicate prefix " + part.prefix() + " in " + listName + ".");
      }
      parts.add(part);
      names.add(part.name());
      prefixes.add(part.prefix());
    }

    PartList combine(PartList other, String name, String otherName) {
      Set<String> sharedNames = new TreeSet<>(names);
      sharedNames.retainAll(other.names);
      if (!sharedNames.isEmpty()) {
        throw invalid(
            "Duplicate part name(s) "
                + String.join(", ", sharedNames)
                + " between "
                + name
                + " and "
                + otherName
                + ".");
      }
      Set<String> sharedPrefixes = new TreeSet<>(prefixes);
      sharedPrefixes.retainAll(other.prefixes);
      if (!sharedPrefixes.isEmpty()) {
        throw invalid(
            "Duplicate prefix(es) "
                + String.join(", ", sharedPrefixes)
                + " between "
                + name
                + " and "
                + otherName
                + ".");
      }
      PartList both = new PartList();
      both.parts.addAll(parts);
      both.parts.addAll(other.parts);
      both.names.addAll(names);
      both.names.addAll(other.names);
      both.prefixes.addAll(prefixes);
      both.prefixes.addAll(other.prefixes);
      return both;
    }
  }
}
