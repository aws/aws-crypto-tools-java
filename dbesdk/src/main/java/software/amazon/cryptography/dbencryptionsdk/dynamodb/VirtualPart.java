// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * One piece of a {@link VirtualField}: a string attribute's value, changed by its transformations.
 */
public final class VirtualPart {

  private final String location;
  private final List<VirtualTransform> transformations;

  private VirtualPart(Builder builder) {
    this.location = builder.location;
    this.transformations = Required.optionalList(builder.transformations, "transformations");
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this part's values; transformations that were never set stay unset. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.location = location;
    builder.transformations = transformations.isEmpty() ? null : transformations;
    return builder;
  }

  /** The document path of the value. */
  public String location() {
    return location;
  }

  /** The transformations, applied in order. Unmodifiable. */
  public List<VirtualTransform> transformations() {
    return transformations;
  }

  /** Equal when the locations and transformations are equal, transformations in order. */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof VirtualPart)) {
      return false;
    }
    VirtualPart other = (VirtualPart) o;
    return location.equals(other.location) && transformations.equals(other.transformations);
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + location.hashCode();
    hashCode = 31 * hashCode + transformations.hashCode();
    return hashCode;
  }

  /** Leaves out transformations that were never set. */
  @Override
  public String toString() {
    return ModelToString.of("VirtualPart")
        .add("location", location)
        .add("transformations", transformations.isEmpty() ? null : transformations)
        .build();
  }

  /** Builds a {@link VirtualPart}; the location is required. */
  public static final class Builder {

    private String location;
    private List<VirtualTransform> transformations;

    private Builder() {}

    /** Required: the document path of a signed string attribute, such as {@code state}. */
    public Builder location(String location) {
      this.location = location;
      return this;
    }

    public Builder transformations(VirtualTransform... transformations) {
      return transformations(Arrays.asList(transformations));
    }

    public Builder transformations(Collection<VirtualTransform> transformations) {
      this.transformations = ImmutableCopies.list(transformations);
      return this;
    }

    /**
     * Builds the {@code VirtualPart}.
     *
     * @throws InvalidConfigurationException if the location is unset or empty, or the
     *     transformations were set empty
     */
    public VirtualPart build() {
      Required.nonEmpty(location, "location");
      return new VirtualPart(this);
    }
  }
}
