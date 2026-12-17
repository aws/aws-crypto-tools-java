// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Objects;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * A part of a {@link CompoundBeacon} that holds a signed attribute's plaintext, written after its
 * prefix. The attribute must be {@code signOnly} or {@code signAndIncludeInEncryptionContext} in
 * the table's {@link ItemEncryptionSchema}.
 */
public final class SignedPart {

  private final String name;
  private final String prefix;
  private final String location;

  private SignedPart(Builder builder) {
    this.name = builder.name;
    this.prefix = builder.prefix;
    this.location = builder.location;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this part's values. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.name = name;
    builder.prefix = prefix;
    builder.location = location;
    return builder;
  }

  /** The part's name, which constructors refer to. */
  public String name() {
    return name;
  }

  /** The text written before the part's value, which identifies the part. */
  public String prefix() {
    return prefix;
  }

  /**
   * The document path of the value; empty when the value is the attribute named {@link #name()}.
   */
  public Optional<String> location() {
    return Optional.ofNullable(location);
  }

  /**
   * Equal when the names, prefixes and locations are equal. An unset location is not equal to one
   * set to the name: unset, the name is read as one attribute name, while a set location is read as
   * a document path.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof SignedPart)) {
      return false;
    }
    SignedPart other = (SignedPart) o;
    return name.equals(other.name)
        && prefix.equals(other.prefix)
        && Objects.equals(location, other.location);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + name.hashCode();
    hashCode = 31 * hashCode + prefix.hashCode();
    hashCode = 31 * hashCode + Objects.hashCode(location);
    return hashCode;
  }

  @Override
  public String toString() {
    return ModelToString.of("SignedPart")
        .add("name", name)
        .add("prefix", prefix)
        .add("location", location)
        .build();
  }

  /** Builds a {@link SignedPart}; the name and prefix are required. */
  public static final class Builder {

    private String name;
    private String prefix;
    private String location;

    private Builder() {}

    public Builder name(String name) {
      this.name = name;
      return this;
    }

    /** No part's prefix may start with another part's prefix. */
    public Builder prefix(String prefix) {
      this.prefix = prefix;
      return this;
    }

    /**
     * The document path of the value, such as {@code Location.Building}. When unset, the value is
     * the attribute named by {@link #name}, read as a name rather than a path.
     */
    public Builder location(String location) {
      this.location = location;
      return this;
    }

    /**
     * Builds the {@code SignedPart}.
     *
     * @throws InvalidConfigurationException if the name is unset, or the prefix or a set location
     *     is unset or empty
     */
    public SignedPart build() {
      Required.value(name, "name");
      Required.nonEmpty(prefix, "prefix");
      if (location != null) {
        Required.nonEmpty(location, "location");
      }
      return new SignedPart(this);
    }
  }
}
