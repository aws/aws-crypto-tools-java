// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A beacon whose value joins several parts, each written as its prefix and value, separated by the
 * separator character. With an encrypted part it is written as {@code aws_dbe_b_<name>}; with only
 * signed parts it holds plaintext, is written as {@code <name>}, and is signed. List it in {@link
 * BeaconConfig.Builder#compoundBeacons}.
 *
 * <p>The beacon's parts are its own {@link #encrypted()} and {@link #signed()} parts plus any of
 * {@link BeaconConfig}'s shared parts that its constructors name. With no constructors, it has one
 * constructor of all its own parts, signed parts first, all required.
 */
public final class CompoundBeacon {

  private final String name;
  private final char separator;
  private final List<EncryptedPart> encrypted;
  private final List<SignedPart> signed;
  private final List<CompoundBeaconConstructor> constructors;

  private CompoundBeacon(Builder builder) {
    this.name = builder.name;
    this.separator = builder.separator;
    this.encrypted = Required.optionalList(builder.encrypted, "encrypted");
    this.signed = Required.optionalList(builder.signed, "signed");
    this.constructors = Required.optionalList(builder.constructors, "constructors");
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this beacon's values; a list that was never set stays unset. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.name = name;
    builder.separator = separator;
    builder.encrypted = encrypted.isEmpty() ? null : encrypted;
    builder.signed = signed.isEmpty() ? null : signed;
    builder.constructors = constructors.isEmpty() ? null : constructors;
    return builder;
  }

  public String name() {
    return name;
  }

  /** The character written between parts. */
  public char separator() {
    return separator;
  }

  /** The beacon's own encrypted parts. Unmodifiable. */
  public List<EncryptedPart> encrypted() {
    return encrypted;
  }

  /** The beacon's own signed parts. Unmodifiable. */
  public List<SignedPart> signed() {
    return signed;
  }

  /** The constructors, in the order they are tried; empty when the default constructor is used. */
  public List<CompoundBeaconConstructor> constructors() {
    return constructors;
  }

  /**
   * Equal when the names, separators, parts and constructors are equal, lists in order. Unset
   * constructors compare as an empty list, not as the default constructor written out: the default
   * is built from every part, all required, and needs the beacon's own parts, so the two are not
   * the same configuration.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof CompoundBeacon)) {
      return false;
    }
    CompoundBeacon other = (CompoundBeacon) o;
    return (name.equals(other.name)
        && separator == other.separator
        && encrypted.equals(other.encrypted)
        && signed.equals(other.signed)
        && constructors.equals(other.constructors));
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + name.hashCode();
    hashCode = 31 * hashCode + separator;
    hashCode = 31 * hashCode + encrypted.hashCode();
    hashCode = 31 * hashCode + signed.hashCode();
    hashCode = 31 * hashCode + constructors.hashCode();
    return hashCode;
  }

  /** Leaves out the lists that were never set. */
  @Override
  public String toString() {
    return ModelToString.of("CompoundBeacon")
        .add("name", name)
        .add("separator", separator)
        .add("encrypted", encrypted.isEmpty() ? null : encrypted)
        .add("signed", signed.isEmpty() ? null : signed)
        .add("constructors", constructors.isEmpty() ? null : constructors)
        .build();
  }

  /** Builds a {@link CompoundBeacon}; the name and separator are required. */
  public static final class Builder {

    private String name;
    private Character separator;
    private List<EncryptedPart> encrypted;
    private List<SignedPart> signed;
    private List<CompoundBeaconConstructor> constructors;

    private Builder() {}

    public Builder name(String name) {
      this.name = name;
      return this;
    }

    /** Required. Choose a character that no part's value or prefix contains. */
    public Builder separator(char separator) {
      this.separator = separator;
      return this;
    }

    public Builder encrypted(EncryptedPart... parts) {
      return encrypted(Arrays.asList(parts));
    }

    public Builder encrypted(Collection<EncryptedPart> parts) {
      this.encrypted = ImmutableCopies.list(parts);
      return this;
    }

    public Builder signed(SignedPart... parts) {
      return signed(Arrays.asList(parts));
    }

    public Builder signed(Collection<SignedPart> parts) {
      this.signed = ImmutableCopies.list(parts);
      return this;
    }

    /**
     * The ways to build the value, tried in order. When never set, the default constructor is used.
     */
    public Builder constructors(CompoundBeaconConstructor... constructors) {
      return constructors(Arrays.asList(constructors));
    }

    public Builder constructors(Collection<CompoundBeaconConstructor> constructors) {
      this.constructors = ImmutableCopies.list(constructors);
      return this;
    }

    /**
     * Builds the {@code CompoundBeacon}.
     *
     * @throws InvalidConfigurationException if the name or separator is unset, or a list was set
     *     empty
     */
    public CompoundBeacon build() {
      Required.value(name, "name");
      Required.value(separator, "separator");
      return new CompoundBeacon(this);
    }
  }
}
