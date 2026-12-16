// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A beacon version's write-path assembly (SearchInfo.dfy {@code BeaconVersion}): given an
 * item and the derived per-beacon HMAC keys, produce the beacon attributes to add to the
 * item. The version holds its beacons (standard and compound) and virtual fields together,
 * and emits them in two passes mirroring the Dafny source:
 * <ul>
 *   <li>{@link #generateSignedBeacons} — the fully-signed compound beacons, computed from
 *       plaintext part values and signed into the item <em>before</em> encryption, each as
 *       attribute {@code <name>} ({@code GenerateSignedBeacons}).
 *   <li>{@link #generateEncryptedBeacons} — the standard beacons and the compound beacons
 *       with an encrypted part, written <em>after</em> encryption, each as
 *       {@code aws_dbe_b_<name>} ({@code GenerateEncryptedBeacons}).
 * </ul>
 *
 * <p>The HMAC-key map is an input (derived by {@link BeaconKeyDerivation} from the beacon
 * key the MPL key store returns); retrieving that key and merging these attributes into the
 * item is the {@link software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.SearchInfo}
 * seam, not this class.
 */
public final class BeaconVersion {

  /** The attribute-name prefix every encrypted beacon is written under. */
  public static final String BEACON_PREFIX = "aws_dbe_b_";

  private final List<Beacon> beacons;
  private final Map<String, Beacon> beaconsByName;
  private final Map<String, VirtualFieldEvaluator> virtualFields;
  private final List<String> standardBeaconNames;
  // Every ENCRYPT_AND_SIGN field, including those a beacon of the same name covers. The query
  // rewrite rejects one that no beacon covers (GetBeacon2), and a query naming any of them needs
  // a partition when the table has several (UsesEncryptedField).
  private final Set<String> encryptedFields;
  // Dafny resolves attributes in name order (SortedSets over CharLess; the DB-ESDK builds with
  // unicode-char:false, so a char is a UTF-16 code unit, as in String.compareTo), and the first
  // failure in that order is the one reported.
  private final List<VirtualFieldEvaluator> virtualFieldsByName;
  private final List<CompoundBeaconAssembler> compoundBeaconsByName;

  private BeaconVersion(
    List<Beacon> beacons,
    Map<String, Beacon> beaconsByName,
    Map<String, VirtualFieldEvaluator> virtualFields,
    List<String> standardBeaconNames,
    Set<String> encryptedFields
  ) {
    this.beacons = beacons;
    this.beaconsByName = beaconsByName;
    this.virtualFields = virtualFields;
    this.standardBeaconNames = standardBeaconNames;
    this.encryptedFields = encryptedFields;
    List<VirtualFieldEvaluator> fields = new ArrayList<>(virtualFields.values());
    fields.sort(Comparator.comparing(VirtualFieldEvaluator::name));
    this.virtualFieldsByName = ImmutableCopies.list(fields);
    List<CompoundBeaconAssembler> compounds = new ArrayList<>();
    for (Beacon beacon : beacons) {
      if (beacon instanceof Beacon.Compound) {
        Beacon.Compound compound = (Beacon.Compound) beacon;
        compounds.add(compound.beacon());
      }
    }
    compounds.sort(Comparator.comparing(CompoundBeaconAssembler::name));
    this.compoundBeaconsByName = ImmutableCopies.list(compounds);
  }

  /**
   * Build a beacon version from standard beacons only — no compound beacons or virtual
   * fields. Convenience for the standard-beacon write path.
   *
   * @throws InvalidConfigurationException if two beacons share a name
   */
  public static BeaconVersion of(List<StandardBeaconHasher> standardBeacons) {
    List<Beacon> wrapped = new ArrayList<>(standardBeacons.size());
    for (StandardBeaconHasher beacon : standardBeacons) {
      wrapped.add(new Beacon.Standard(beacon));
    }
    return create(wrapped, Collections.emptyMap());
  }

  /**
   * Build a beacon version from its full set of beacons (standard and compound) and the
   * virtual fields they may read.
   *
   * @throws InvalidConfigurationException if two beacons share a name (ConfigToInfo: "Duplicate ...
   *     name")
   */
  public static BeaconVersion create(
    List<Beacon> beacons,
    Map<String, VirtualFieldEvaluator> virtualFields
  ) {
    return create(beacons, virtualFields, Collections.emptySet());
  }

  /**
   * Build a beacon version with its beacons, virtual fields, and every encrypted
   * (ENCRYPT_AND_SIGN) field name, so the query rewrite can reject a query that references an
   * encrypted field with no beacon, and require a partition for one that does.
   *
   * @throws InvalidConfigurationException if two beacons share a name (ConfigToInfo: "Duplicate ...
   *     name")
   */
  public static BeaconVersion create(
    List<Beacon> beacons,
    Map<String, VirtualFieldEvaluator> virtualFields,
    Set<String> encryptedFields
  ) {
    List<String> standardNames = new ArrayList<>();
    Map<String, Beacon> byName = new LinkedHashMap<>();
    for (Beacon beacon : beacons) {
      if (byName.containsKey(beacon.name())) {
        throw InvalidConfigurationException
          .builder()
          .message("Duplicate beacon name : " + beacon.name())
          .build();
      }
      byName.put(beacon.name(), beacon);
      if (beacon instanceof Beacon.Standard) {
        standardNames.add(beacon.name());
      }
    }
    return new BeaconVersion(
      ImmutableCopies.list(beacons),
      ImmutableCopies.map(byName),
      ImmutableCopies.map(virtualFields),
      ImmutableCopies.list(standardNames),
      ImmutableCopies.set(encryptedFields)
    );
  }

  /** Whether {@code field} names a configured beacon (SearchInfo.dfy {@code IsBeacon}). */
  public boolean isBeacon(String field) {
    return beaconsByName.containsKey(field);
  }

  /** The beacon configured under {@code field}, or {@code null} if none. */
  public Beacon getBeacon(String field) {
    return beaconsByName.get(field);
  }

  /** Every ENCRYPT_AND_SIGN field name, including those a beacon of the same name covers. */
  public Set<String> encryptedFields() {
    return encryptedFields;
  }

  /**
   * The standard-beacon names whose HMAC keys must be derived for this version. A compound
   * beacon's encrypted part reuses the key of the standard beacon it references, which is
   * itself a configured standard beacon, so this list covers every key needed.
   */
  public List<String> beaconNames() {
    return standardBeaconNames;
  }

  /**
   * The names of the signed (non-encrypted) beacons — the fully-signed compound beacons,
   * which {@code addSignedBeacons} writes before encryption as attribute {@code <name>}
   * (SearchInfo.dfy {@code ListSignedBeacons}). Each must be configured SIGN_ONLY on the
   * item encryptor so {@code EncryptItem} authenticates it (transforms Index.dfy
   * {@code AddSignedBeaconActions}).
   */
  public List<String> listSignedBeacons() {
    List<String> names = new ArrayList<>();
    for (Beacon beacon : beacons) {
      if (!beacon.isEncrypted()) {
        names.add(beacon.name());
      }
    }
    return names;
  }

  /**
   * The signed beacons for an item, each as attribute {@code <name>}: the fully-signed
   * compound beacons, from plaintext part values. Signed into the item before encryption.
   */
  public Map<String, AttributeValue> generateSignedBeacons(
    Map<String, AttributeValue> item,
    int partition
  ) {
    return generate(item, null, Kind.SIGNED, partition);
  }

  /**
   * The encrypted beacons for an item, each as {@code aws_dbe_b_<name>}: the standard
   * beacons and the compound beacons with an encrypted part. Added after encryption.
   *
   * @param hmacKeys beacon name -&gt; per-beacon HMAC key ({@link BeaconKeyDerivation})
   * @throws InternalException if a required HMAC key is missing from {@code hmacKeys}
   */
  public Map<String, AttributeValue> generateEncryptedBeacons(
    Map<String, AttributeValue> item,
    Map<String, byte[]> hmacKeys,
    int partition
  ) {
    return generate(item, hmacKeys, Kind.ENCRYPTED, partition);
  }

  /**
   * The "plain" beacons for an item — every beacon, signed and encrypted alike, computed
   * keyless and stored under its {@code beaconName()} (SearchInfo.dfy
   * {@code GeneratePlainBeacons} = {@code GenerateBeacons2(.., DontUseKeys, AnyBeacon, ..)}).
   *
   * <p>These are not written to the item; the read-path output filter recomputes them from
   * each decrypted item and evaluates the beaconized query against {@code item + these}.
   * Keyless here means plaintext (not hashed): the query's compared values are left
   * plaintext under {@code DontUseKeys} too, so the re-filter reproduces the original
   * plaintext comparison and removes the beacon query's false positives.
   */
  public Map<String, AttributeValue> generatePlainBeacons(
    Map<String, AttributeValue> item,
    int partition
  ) {
    return generate(item, null, Kind.ANY, partition);
  }

  /**
   * Every virtual field's value for an item, by field name (DDBSupport.dfy
   * {@code GetVirtualFields}). A field whose value is absent is left out.
   *
   * @throws InvalidItemException if a field's part location holds a binary, a set, a list or a map
   */
  public Map<String, String> virtualFieldValues(Map<String, AttributeValue> item) {
    Map<String, String> values = new LinkedHashMap<>();
    for (VirtualFieldEvaluator field : virtualFieldsByName) {
      field.getValue(item).ifPresent(value -> values.put(field.name(), value));
    }
    return Collections.unmodifiableMap(values);
  }

  /**
   * Every compound beacon's plaintext value for an item, by beacon name (DDBSupport.dfy
   * {@code GetCompoundBeacons}, which calls {@code getNaked}): each part contributes its prefix
   * and plaintext, encrypted parts included. A beacon no constructor can build is left out.
   *
   * @throws InvalidItemException if a part's value contains the beacon's split character, or a part's
   *     location holds a binary, a set, a list or a map
   */
  public Map<String, String> compoundBeaconValues(
    Map<String, AttributeValue> item,
    int partition
  ) {
    Map<String, String> values = new LinkedHashMap<>();
    for (CompoundBeaconAssembler beacon : compoundBeaconsByName) {
      beacon
        .getValue(item, virtualFields, null, partition)
        .ifPresent(value -> values.put(beacon.name(), value));
    }
    return Collections.unmodifiableMap(values);
  }

  // Which beacons a generation pass emits (Dafny BeaconType / IsBeaconOfType).
  private enum Kind {
    SIGNED,
    ENCRYPTED,
    ANY,
  }

  // GenerateBeacons2: for every beacon of the requested kind that is not PartOnly and
  // whose value is present, add beaconName -> value. A null key map yields the keyless
  // (plaintext) value; a key map yields the keyed value.
  private Map<String, AttributeValue> generate(
    Map<String, AttributeValue> item,
    Map<String, byte[]> hmacKeys,
    Kind kind,
    int partition
  ) {
    Map<String, AttributeValue> result = new LinkedHashMap<>();
    for (Beacon beacon : beacons) {
      if (!kindMatches(kind, beacon) || beacon.isPartOnly()) {
        continue;
      }
      beacon
        .attributeHash(item, virtualFields, hmacKeys, partition)
        .ifPresent(value -> result.put(beacon.beaconName(), value));
    }
    return result;
  }

  private static boolean kindMatches(Kind kind, Beacon beacon) {
    switch (kind) {
      case SIGNED:
        return !beacon.isEncrypted();
      case ENCRYPTED:
        return beacon.isEncrypted();
      case ANY:
        return true;
      default:
        throw InternalException.builder().message("Unknown beacon kind " + kind).build();
    }
  }
}
