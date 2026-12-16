// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;

/**
 * A beacon as the write path sees it, unifying standard and compound beacons so a
 * {@link BeaconVersion} can hold and iterate them together (SearchInfo.dfy
 * {@code datatype Beacon = Standard | Compound}). Each beacon reports whether it is
 * encrypted — which decides which write pass emits it and under what attribute name — and
 * computes its value for an item.
 */
public abstract class Beacon {
  // Package-private: the subtypes in this package are the only ones.
  Beacon() {}

  /** The beacon's configured name. */
  public abstract String name();

  /** The attribute name the beacon value is stored under. */
  public abstract String beaconName();

  /**
   * Whether this beacon is written to the encrypted output ({@code true}) or signed into
   * the item before encryption ({@code false}). Standard beacons are always encrypted;
   * a compound beacon is encrypted iff it has an encrypted part.
   */
  public abstract boolean isEncrypted();

  /** Whether this beacon is PartOnly and so must never be written to the item on its own. */
  public abstract boolean isPartOnly();

  /**
   * The beacon value for an item, or empty when the source field is absent (standard) or
   * no constructor is satisfied (compound).
   *
   * @param hmacKeys per-beacon HMAC keys, or {@code null} for the keyless plaintext value
   *                 (the form signed into the item before encryption)
   */
  public abstract Optional<AttributeValue> attributeHash(
    Map<String, AttributeValue> item,
    Map<String, VirtualFieldEvaluator> virtualFields,
    Map<String, byte[]> hmacKeys,
    int partition
  );

  /**
   * The beacon value for a query value (SearchInfo.dfy {@code Beacon.GetBeaconValue}): the
   * form a compared value in a query is rewritten to so DynamoDB matches on the stored
   * beacon. Under {@link MaybeKeyMap.DontUseKeys} the value is returned unchanged (the
   * output-filter path compares plaintext); otherwise it is beaconized under the resolved
   * keys.
   *
   * @param forEquality whether the operation is equality ({@code =}, {@code <>}, {@code IN})
   * @param forContains whether the operation is {@code contains}
   * @throws UnsupportedRequestException if a key id was required but the query has none
   * @throws InternalException if a required key is missing
   */
  public abstract AttributeValue getBeaconValue(
    AttributeValue value,
    MaybeKeyMap keys,
    boolean forEquality,
    boolean forContains,
    int partition
  );

  /**
   * How many queries cover every partition of this beacon for a query value (SearchInfo.dfy
   * {@code Beacon.getNumQueries}), at most {@code maximum}.
   *
   * @param maximum the table's maximum number of partitions
   * @param value the compared value as a string; "" for a value of another type
   */
  public abstract int numberOfQueries(int maximum, String value);

  /** A standard beacon; always encrypted, written as {@code aws_dbe_b_<name>}. */
  public static final class Standard extends Beacon {
    private final StandardBeaconHasher beacon;

    public Standard(StandardBeaconHasher beacon) {
      this.beacon = beacon;
    }

    public StandardBeaconHasher beacon() {
      return beacon;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Standard)) {
        return false;
      }
      Standard that = (Standard) other;
      return Objects.equals(beacon, that.beacon);
    }

    @Override
    public int hashCode() {
      return Objects.hash(beacon);
    }

    @Override
    public String toString() {
      return "Standard[beacon=" + beacon + "]";
    }

    @Override
    public String name() {
      return beacon.name();
    }

    @Override
    public String beaconName() {
      return BeaconVersion.BEACON_PREFIX + beacon.name();
    }

    @Override
    public boolean isEncrypted() {
      return true;
    }

    @Override
    public boolean isPartOnly() {
      return beacon.isPartOnly();
    }

    @Override
    public int numberOfQueries(int maximum, String value) {
      return PartitionCounts.queriesFor(beacon.numberOfPartitions(), maximum);
    }

    @Override
    public Optional<AttributeValue> attributeHash(
      Map<String, AttributeValue> item,
      Map<String, VirtualFieldEvaluator> virtualFields,
      Map<String, byte[]> hmacKeys,
      int partition
    ) {
      if (hmacKeys == null) {
        return beacon.getNaked(item, virtualFields);
      }
      byte[] key = hmacKeys.get(beacon.keyName());
      if (key == null) {
        throw InternalException
          .builder()
          .message("Internal error, no key for " + beacon.keyName())
          .build();
      }
      return beacon.getHash(item, virtualFields, key, partition);
    }

    @Override
    public AttributeValue getBeaconValue(
      AttributeValue value,
      MaybeKeyMap keys,
      boolean forEquality,
      boolean forContains,
      int partition
    ) {
      if (keys instanceof MaybeKeyMap.DontUseKeys) {
        return value;
      }
      if (keys instanceof MaybeKeyMap.ShouldHaveKeys) {
        throw UnsupportedRequestException
          .builder()
          .message(
            "Need KeyId because of beacon " +
            beacon.keyName() +
            " but no KeyId found in query"
          )
          .build();
      }
      byte[] key = ((MaybeKeyMap.Keys) keys).keys().get(beacon.keyName());
      if (key == null) {
        throw InternalException
          .builder()
          .message("Internal error. Beacon " + beacon.keyName() + " has no key.")
          .build();
      }
      return beacon.getBeaconValue(value, key, forContains, partition);
    }

  }

  /**
   * A compound beacon; encrypted iff it has an encrypted part. An encrypted compound
   * beacon is written as {@code aws_dbe_b_<name>}, a fully-signed one as {@code <name>}
   * (ConfigToInfo CreateCompoundBeacon).
   */
  public static final class Compound extends Beacon {
    private final CompoundBeaconAssembler beacon;

    public Compound(CompoundBeaconAssembler beacon) {
      this.beacon = beacon;
    }

    public CompoundBeaconAssembler beacon() {
      return beacon;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Compound)) {
        return false;
      }
      Compound that = (Compound) other;
      return Objects.equals(beacon, that.beacon);
    }

    @Override
    public int hashCode() {
      return Objects.hash(beacon);
    }

    @Override
    public String toString() {
      return "Compound[beacon=" + beacon + "]";
    }

    @Override
    public String name() {
      return beacon.name();
    }

    @Override
    public String beaconName() {
      return beacon.isEncrypted()
        ? BeaconVersion.BEACON_PREFIX + beacon.name()
        : beacon.name();
    }

    @Override
    public boolean isEncrypted() {
      return beacon.isEncrypted();
    }

    @Override
    public boolean isPartOnly() {
      return false;
    }

    @Override
    public int numberOfQueries(int maximum, String value) {
      return beacon.numberOfQueries(maximum, value);
    }

    @Override
    public Optional<AttributeValue> attributeHash(
      Map<String, AttributeValue> item,
      Map<String, VirtualFieldEvaluator> virtualFields,
      Map<String, byte[]> hmacKeys,
      int partition
    ) {
      return beacon
        .getValue(item, virtualFields, hmacKeys, partition)
        .map(AttributeValue::fromS);
    }

    @Override
    public AttributeValue getBeaconValue(
      AttributeValue value,
      MaybeKeyMap keys,
      boolean forEquality,
      boolean forContains,
      int partition
    ) {
      if (keys instanceof MaybeKeyMap.DontUseKeys) {
        return value;
      }
      return beacon.getBeaconValue(value, keys, forEquality, partition);
    }

  }
}
