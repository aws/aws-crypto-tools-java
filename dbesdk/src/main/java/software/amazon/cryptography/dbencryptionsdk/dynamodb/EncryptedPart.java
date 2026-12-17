// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * A part of a {@link CompoundBeacon} that holds a standard beacon's value, written after its
 * prefix. The beacon must be the one listed in {@link BeaconConfig.Builder#standardBeacons} under
 * its name, or equal to it, and must not be set-valued.
 */
public final class EncryptedPart {

  private final StandardBeacon beacon;
  private final String prefix;

  private EncryptedPart(Builder builder) {
    this.beacon = builder.beacon;
    this.prefix = builder.prefix;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this part's values. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.beacon = beacon;
    builder.prefix = prefix;
    return builder;
  }

  /** The standard beacon whose value this part holds. */
  public StandardBeacon beacon() {
    return beacon;
  }

  /** The text written before the part's value, which identifies the part. */
  public String prefix() {
    return prefix;
  }

  /** Equal when the beacons and prefixes are equal. */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof EncryptedPart)) {
      return false;
    }
    EncryptedPart other = (EncryptedPart) o;
    return beacon.equals(other.beacon) && prefix.equals(other.prefix);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + beacon.hashCode();
    hashCode = 31 * hashCode + prefix.hashCode();
    return hashCode;
  }

  @Override
  public String toString() {
    return ModelToString.of("EncryptedPart").add("beacon", beacon).add("prefix", prefix).build();
  }

  /** Builds an {@link EncryptedPart}; the beacon and prefix are required. */
  public static final class Builder {

    private StandardBeacon beacon;
    private String prefix;

    private Builder() {}

    public Builder beacon(StandardBeacon beacon) {
      this.beacon = beacon;
      return this;
    }

    /** No part's prefix may start with another part's prefix. */
    public Builder prefix(String prefix) {
      this.prefix = prefix;
      return this;
    }

    /**
     * Builds the {@code EncryptedPart}.
     *
     * @throws InvalidConfigurationException if the beacon is unset or the prefix unset or empty
     */
    public EncryptedPart build() {
      Required.value(beacon, "beacon");
      Required.nonEmpty(prefix, "prefix");
      return new EncryptedPart(this);
    }
  }
}
