// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Objects;
import java.util.Optional;

/**
 * The style of a {@link StandardBeacon}: whether it beaconizes a Set element-wise, whether it
 * shares another beacon's key so equal values across the two collide, and whether it is usable only
 * inside a compound beacon. A beacon configured with no style hashes its scalar value under its own
 * key and is written to the item directly.
 */
public final class BeaconStyle {

  private final boolean asSet;
  private final StandardBeacon sharedWith; // null unless shared / sharedSet
  private final boolean partOnly;

  private BeaconStyle(boolean asSet, StandardBeacon sharedWith, boolean partOnly) {
    this.asSet = asSet;
    this.sharedWith = sharedWith;
    this.partOnly = partOnly;
  }

  /** Beaconize each element of a Set attribute rather than hashing the attribute whole. */
  public static BeaconStyle asSet() {
    return new BeaconStyle(true, null, false);
  }

  /**
   * Hash under {@code other}'s key, so equal values stored under this beacon and under {@code
   * other} produce the same beacon value and can be compared. {@code other} must have the same bit
   * length, must not be shared itself, and must be the beacon listed in {@link
   * BeaconConfig.Builder#standardBeacons} under its name, or equal to it.
   */
  public static BeaconStyle shared(StandardBeacon other) {
    return new BeaconStyle(false, Objects.requireNonNull(other, "other"), false);
  }

  /** {@link #shared(StandardBeacon) Shared} with {@code other} and {@link #asSet() set-valued}. */
  public static BeaconStyle sharedSet(StandardBeacon other) {
    return new BeaconStyle(true, Objects.requireNonNull(other, "other"), false);
  }

  /**
   * Usable only as a part of a compound beacon; a PartOnly beacon is never written to the item on
   * its own.
   */
  public static BeaconStyle partOnly() {
    return new BeaconStyle(false, null, true);
  }

  /** Whether the beacon is set-valued: {@link #asSet()} or {@link #sharedSet(StandardBeacon)}. */
  public boolean isAsSet() {
    return asSet;
  }

  /** The beacon whose key this one hashes under; empty unless shared or shared-set. */
  public Optional<StandardBeacon> sharedWith() {
    return Optional.ofNullable(sharedWith);
  }

  /** Whether the beacon is {@link #partOnly()}. */
  public boolean isPartOnly() {
    return partOnly;
  }

  /** Equal when both are the same style and, if shared, shared with equal beacons. */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof BeaconStyle)) {
      return false;
    }
    BeaconStyle other = (BeaconStyle) o;
    return asSet == other.asSet
        && partOnly == other.partOnly
        && Objects.equals(sharedWith, other.sharedWith);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + Boolean.hashCode(asSet);
    hashCode = 31 * hashCode + Boolean.hashCode(partOnly);
    hashCode = 31 * hashCode + Objects.hashCode(sharedWith);
    return hashCode;
  }

  /**
   * Names the style (PartOnly, Shared, AsSet, SharedSet), with the beacon a shared style shares.
   */
  @Override
  public String toString() {
    return ModelToString.of("BeaconStyle")
        .add("style", styleName())
        .add("sharedWith", sharedWith)
        .build();
  }

  private String styleName() {
    if (partOnly) {
      return "PartOnly";
    }
    if (sharedWith == null) {
      return "AsSet";
    }
    return asSet ? "SharedSet" : "Shared";
  }
}
