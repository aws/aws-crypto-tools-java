// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A value built from parts of signed attributes, for a beacon to hash; it is never written to the
 * item. List it in {@link BeaconConfig.Builder#virtualFields}, and point a beacon at it with {@link
 * StandardBeacon.Builder#virtualField}.
 */
public final class VirtualField {

  private final String name;
  private final List<VirtualPart> parts;

  private VirtualField(Builder builder) {
    this.name = builder.name;
    this.parts = builder.parts;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this field's values. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.name = name;
    builder.parts = parts;
    return builder;
  }

  public String name() {
    return name;
  }

  /** The parts, joined in order. Unmodifiable. */
  public List<VirtualPart> parts() {
    return parts;
  }

  /** Equal when the names and parts are equal, parts in order. */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof VirtualField)) {
      return false;
    }
    VirtualField other = (VirtualField) o;
    return name.equals(other.name) && parts.equals(other.parts);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + name.hashCode();
    hashCode = 31 * hashCode + parts.hashCode();
    return hashCode;
  }

  @Override
  public String toString() {
    return ModelToString.of("VirtualField").add("name", name).add("parts", parts).build();
  }

  /** Builds a {@link VirtualField}; the name and at least one part are required. */
  public static final class Builder {

    private String name;
    private List<VirtualPart> parts;

    private Builder() {}

    public Builder name(String name) {
      this.name = name;
      return this;
    }

    public Builder parts(VirtualPart... parts) {
      return parts(Arrays.asList(parts));
    }

    public Builder parts(Collection<VirtualPart> parts) {
      this.parts = ImmutableCopies.list(parts);
      return this;
    }

    /**
     * Builds the {@code VirtualField}.
     *
     * @throws InvalidConfigurationException if the name is unset or there are no parts
     */
    public VirtualField build() {
      Required.value(name, "name");
      Required.nonEmpty(parts, "parts");
      return new VirtualField(this);
    }
  }
}
