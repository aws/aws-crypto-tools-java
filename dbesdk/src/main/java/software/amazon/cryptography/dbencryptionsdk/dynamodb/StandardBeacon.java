// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * A beacon over one encrypted value: a truncated keyed hash of the plaintext, written to the item
 * as {@code aws_dbe_b_<name>} so the value can be found by an equality query without decrypting.
 * List it in {@link BeaconConfig.Builder#standardBeacons}.
 */
public final class StandardBeacon {

  private static final int MIN_BIT_LENGTH = 1;
  private static final int MAX_BIT_LENGTH = 63;
  private static final int MIN_NUMBER_OF_PARTITIONS = 1;
  private static final int MAX_NUMBER_OF_PARTITIONS = 255;

  private final String name;
  private final int bitLength;
  // As set on the builder; null when the location defaults to the virtual field's name or the name.
  private final String location;
  private final BeaconStyle style;
  // The field passed to Builder.virtualField; null otherwise. BeaconConfig checks it against the
  // listed field of that name, which is the one used.
  private final VirtualField virtualField;
  // Null when unset: the beacon then takes the configuration's default number of partitions.
  private final Integer numberOfPartitions;

  private StandardBeacon(Builder builder) {
    this.name = builder.name;
    this.bitLength = builder.bitLength;
    this.location = builder.location;
    this.style = builder.style;
    this.virtualField = builder.virtualField;
    this.numberOfPartitions = builder.numberOfPartitions;
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * A builder holding this beacon's values. A location that defaulted to the name stays a default,
   * so renaming the copy moves its location too; a beacon built over a virtual field keeps hashing
   * the field.
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.name = name;
    builder.bitLength = bitLength;
    builder.location = location;
    builder.style = style;
    builder.virtualField = virtualField;
    builder.numberOfPartitions = numberOfPartitions;
    return builder;
  }

  /** The beacon's name; queries name it as they name the attribute it covers. */
  public String name() {
    return name;
  }

  /** How many bits of the hash the beacon keeps, 1 to 63. */
  public int bitLength() {
    return bitLength;
  }

  /**
   * The document path of the value the beacon hashes: the location set, else the virtual field's
   * name, else the beacon's name.
   */
  public String location() {
    if (location != null) {
      return location;
    }
    return virtualField != null ? virtualField.name() : name;
  }

  /** The beacon's style; empty for a plain beacon. */
  public Optional<BeaconStyle> style() {
    return Optional.ofNullable(style);
  }

  /**
   * The virtual field the beacon was built over with {@link Builder#virtualField}; empty otherwise.
   */
  public Optional<VirtualField> virtualField() {
    return Optional.ofNullable(virtualField);
  }

  /**
   * How many partitions the beacon is split across; empty when it takes {@link
   * BeaconConfig#defaultNumberOfPartitions()}, which only the beacon configuration knows.
   */
  public OptionalInt numberOfPartitions() {
    return numberOfPartitions == null ? OptionalInt.empty() : OptionalInt.of(numberOfPartitions);
  }

  /**
   * Equal when the names, bit lengths, numbers of partitions, styles and {@linkplain #location()
   * locations} are equal. The location is compared as resolved, so a beacon whose location defaults
   * to its name equals one whose location is set to its name. A field passed to {@link
   * Builder#virtualField} is not compared: the field listed under its name is the one used, and
   * when exactly one is listed {@link BeaconConfig.Builder#build()} requires the passed field to
   * equal it. The number of partitions is compared as set: an unset one resolves only in a beacon
   * configuration, so a beacon without it differs from one that sets the configuration's default.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof StandardBeacon)) {
      return false;
    }
    StandardBeacon other = (StandardBeacon) o;
    return (name.equals(other.name)
        && bitLength == other.bitLength
        && location().equals(other.location())
        && Objects.equals(style, other.style)
        && Objects.equals(numberOfPartitions, other.numberOfPartitions));
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + name.hashCode();
    hashCode = 31 * hashCode + bitLength;
    hashCode = 31 * hashCode + location().hashCode();
    hashCode = 31 * hashCode + Objects.hashCode(style);
    hashCode = 31 * hashCode + Objects.hashCode(numberOfPartitions);
    return hashCode;
  }

  /** Prints the resolved location, as {@link #equals} compares it. */
  @Override
  public String toString() {
    return ModelToString.of("StandardBeacon")
        .add("name", name)
        .add("bitLength", bitLength)
        .add("location", location())
        .add("style", style)
        .add("numberOfPartitions", numberOfPartitions)
        .build();
  }

  /** Builds a {@link StandardBeacon}; the name and bit length are required. */
  public static final class Builder {

    private String name;
    private Integer bitLength;
    private String location;
    private BeaconStyle style;
    private VirtualField virtualField;
    private Integer numberOfPartitions;

    private Builder() {}

    /** Required, unless {@link #virtualField} names the beacon. */
    public Builder name(String name) {
      this.name = name;
      return this;
    }

    /**
     * Required: how many bits of the hash to keep, 1 to 63. Fewer bits give more false positives in
     * query results and reveal less about which items share a value.
     */
    public Builder bitLength(int bitLength) {
      this.bitLength = bitLength;
      return this;
    }

    /**
     * The document path of the value to hash, such as {@code Location.City} or {@code Tags[0]};
     * defaults to the name, or to the field's name after {@link #virtualField}. {@link #build()}
     * rejects a beacon given both a location and a virtual field.
     */
    public Builder location(String location) {
      this.location = location;
      return this;
    }

    /**
     * Hash {@code virtualField}'s value: the beacon takes the field's name, which is also its
     * location. List the same field in {@link BeaconConfig.Builder#virtualFields} too; {@link
     * BeaconConfig.Builder#build()} rejects a field that is not listed there or differs from the
     * one listed. {@link #build()} rejects a beacon given both a virtual field and a location.
     */
    public Builder virtualField(VirtualField virtualField) {
      Objects.requireNonNull(virtualField, "virtualField");
      this.name = virtualField.name();
      this.virtualField = virtualField;
      return this;
    }

    public Builder style(BeaconStyle style) {
      this.style = style;
      return this;
    }

    /**
     * How many partitions to split the beacon across: at least 1 and less than {@link
     * BeaconConfig.Builder#maximumNumberOfPartitions}, which the table configuration checks when an
     * interceptor or transforms client is built from it. Defaults to {@link
     * BeaconConfig.Builder#defaultNumberOfPartitions}; null unsets it. Don't change it once an item
     * with this beacon has been written: the beacon value depends on it.
     */
    public Builder numberOfPartitions(Integer numberOfPartitions) {
      this.numberOfPartitions = numberOfPartitions;
      return this;
    }

    /**
     * Builds the {@code StandardBeacon}.
     *
     * @throws InvalidConfigurationException if the name or bit length is unset, the bit length is
     *     outside 1 to 63, the number of partitions is outside 1 to 255, the location is empty, or
     *     both a virtual field and a location are set
     */
    public StandardBeacon build() {
      Required.value(name, "name");
      Required.value(bitLength, "bitLength");
      if (bitLength < MIN_BIT_LENGTH || bitLength > MAX_BIT_LENGTH) {
        throw InvalidConfigurationException.builder()
            .message(
                "Beacon " + name + " has bitLength " + bitLength + "; it must be between 1 and 63.")
            .build();
      }
      if (numberOfPartitions != null
          && (numberOfPartitions < MIN_NUMBER_OF_PARTITIONS
              || numberOfPartitions > MAX_NUMBER_OF_PARTITIONS)) {
        throw InvalidConfigurationException.builder()
            .message(
                "Beacon "
                    + name
                    + " has numberOfPartitions "
                    + numberOfPartitions
                    + "; it must be between 1 and 255.")
            .build();
      }
      if (location != null && virtualField != null) {
        throw InvalidConfigurationException.builder()
            .message(
                "Beacon "
                    + name
                    + " is given both a virtual field and a location. Use virtualField(...) or location(...), not both.")
            .build();
      }
      if (location != null) {
        Required.nonEmpty(location, "location");
      }
      return new StandardBeacon(this);
    }
  }
}
