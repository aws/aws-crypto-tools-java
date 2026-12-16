// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;

/**
 * One part of a compound beacon (CompoundBeacon.dfy {@code BeaconPart}). A part has a
 * non-empty prefix and a source location, and contributes {@code prefix + partValue} to
 * the assembled compound value:
 * <ul>
 *   <li>a {@link Signed} part contributes {@code prefix + plaintext};
 *   <li>an {@link Encrypted} part contributes {@code prefix + beaconHash(plaintext)}
 *       (the standard-beacon hash of the UTF-8 value under the part's key).
 * </ul>
 * A part's location may name a virtual field, so {@link #getString} is virtual-field aware.
 */
public abstract class BeaconPart {
  // Package-private: the subtypes in this package are the only ones.
  BeaconPart() {}

  public abstract String prefix();

  public abstract String name();

  /** The part's located source string (virtual-field aware), or empty if absent. */
  public abstract Optional<String> getString(
    Map<String, AttributeValue> item,
    Map<String, VirtualFieldEvaluator> virtualFields
  );

  /**
   * The stored attributes this part reads (CompoundBeacon.dfy {@code BeaconPart.GetFields}):
   * the location's root key, or that root's virtual-field roots when it names one.
   */
  public abstract List<String> getFields(Map<String, VirtualFieldEvaluator> virtualFields);

  /**
   * The keyed part value: {@code prefix + plaintext} for a signed part,
   * {@code prefix + hash} for an encrypted part. The keyless "naked" value is just
   * {@code prefix + plaintext} for every part and is handled by the caller.
   */
  public abstract String partValue(String data, Map<String, byte[]> hmacKeys, int partition);

  // Resolve a location to its string value, treating a single-segment location that
  // names a virtual field as that field.
  private static Optional<String> locationToString(
    TerminalLocation location,
    Map<String, AttributeValue> item,
    Map<String, VirtualFieldEvaluator> virtualFields
  ) {
    Optional<String> key = location.singleSegmentKey();
    if (key.isPresent() && virtualFields.containsKey(key.get())) {
      return virtualFields.get(key.get()).getValue(item);
    }
    return location.terminalToString(item);
  }

  /** An encrypted part: its value is hashed under the embedded standard beacon's key. */
  public static final class Encrypted extends BeaconPart {
    private final String prefix;
    private final StandardBeaconHasher beacon;

    public Encrypted(String prefix, StandardBeaconHasher beacon) {
      this.prefix = prefix;
      this.beacon = beacon;
    }

    public String prefix() {
      return prefix;
    }

    public StandardBeaconHasher beacon() {
      return beacon;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Encrypted)) {
        return false;
      }
      Encrypted that = (Encrypted) other;
      return Objects.equals(prefix, that.prefix) && Objects.equals(beacon, that.beacon);
    }

    @Override
    public int hashCode() {
      return Objects.hash(prefix, beacon);
    }

    @Override
    public String toString() {
      return "Encrypted[prefix=" + prefix + ", beacon=" + beacon + "]";
    }

    @Override
    public String name() {
      return beacon.name();
    }

    @Override
    public Optional<String> getString(
      Map<String, AttributeValue> item,
      Map<String, VirtualFieldEvaluator> virtualFields
    ) {
      return locationToString(beacon.location(), item, virtualFields);
    }

    @Override
    public List<String> getFields(Map<String, VirtualFieldEvaluator> virtualFields) {
      return beacon.getFields(virtualFields);
    }

    @Override
    public String partValue(
      String data,
      Map<String, byte[]> hmacKeys,
      int partition
    ) {
      byte[] key = hmacKeys.get(beacon.keyName());
      if (key == null) {
        throw InternalException
          .builder()
          .message("Internal error, no key for " + beacon.keyName())
          .build();
      }
      return (
        prefix +
        beacon.hash(data.getBytes(StandardCharsets.UTF_8), key, partition)
      );
    }

  }

  /** A signed part: its value is the plaintext (no key needed). */
  public static final class Signed extends BeaconPart {
    private final String prefix;
    private final String name;
    private final TerminalLocation location;

    public Signed(String prefix, String name, TerminalLocation location) {
      this.prefix = prefix;
      this.name = name;
      this.location = location;
    }

    public String prefix() {
      return prefix;
    }

    public String name() {
      return name;
    }

    public TerminalLocation location() {
      return location;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Signed)) {
        return false;
      }
      Signed that = (Signed) other;
      return Objects.equals(prefix, that.prefix) && Objects.equals(name, that.name) && Objects.equals(location, that.location);
    }

    @Override
    public int hashCode() {
      return Objects.hash(prefix, name, location);
    }

    @Override
    public String toString() {
      return "Signed[prefix=" + prefix + ", name=" + name + ", location=" + location + "]";
    }

    @Override
    public Optional<String> getString(
      Map<String, AttributeValue> item,
      Map<String, VirtualFieldEvaluator> virtualFields
    ) {
      return locationToString(location, item, virtualFields);
    }

    @Override
    public List<String> getFields(Map<String, VirtualFieldEvaluator> virtualFields) {
      String root = location.rootKey();
      VirtualFieldEvaluator virtualField = virtualFields.get(root);
      return virtualField != null ? virtualField.getFields() : Collections.singletonList(root);
    }

    @Override
    public String partValue(
      String data,
      Map<String, byte[]> hmacKeys,
      int partition
    ) {
      return prefix + data;
    }

  }
}
