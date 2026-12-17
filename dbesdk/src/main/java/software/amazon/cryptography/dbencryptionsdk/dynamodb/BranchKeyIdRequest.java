// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * The item an {@link ItemBranchKeyIdSupplier} chooses a branch key for. Immutable. {@code toString}
 * names the attributes but not their values.
 */
public final class BranchKeyIdRequest {

  private final Map<String, AttributeValue> attributes;

  private BranchKeyIdRequest(Builder builder) {
    this.attributes = ImmutableCopies.map(Objects.requireNonNull(builder.attributes, "attributes"));
  }

  /** A builder with no attributes set; {@code attributes} is required. */
  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this request's values. */
  public Builder toBuilder() {
    return new Builder().attributes(attributes);
  }

  /**
   * The item's partition key, its sort key if the table has one, and every attribute the schema
   * marks signAndIncludeInEncryptionContext, by attribute name.
   *
   * <p>For version-2 items only (items whose schema marks at least one attribute
   * signAndIncludeInEncryptionContext), the table name and the key attribute names are in this map
   * too, each as a string attribute value: the logical table name under {@code aws_dbe_table_name},
   * the partition key name under {@code aws_dbe_partition_name}, and, when the table has a sort
   * key, the sort key name under {@code aws_dbe_sort_name}. Version-1 items carry none of these
   * three entries.
   */
  public Map<String, AttributeValue> attributes() {
    return attributes;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof BranchKeyIdRequest
        && attributes.equals(((BranchKeyIdRequest) o).attributes);
  }

  @Override
  public int hashCode() {
    return attributes.hashCode();
  }

  @Override
  public String toString() {
    return "BranchKeyIdRequest(attributes=" + new TreeSet<>(attributes.keySet()) + ")";
  }

  /** Builds a {@link BranchKeyIdRequest}. */
  public static final class Builder {

    private Map<String, AttributeValue> attributes;

    private Builder() {}

    /**
     * Sets the attributes {@link #attributes()} describes; {@link #build()} copies them.
     *
     * @param attributes the item's attributes, by attribute name
     * @return this builder
     */
    public Builder attributes(Map<String, AttributeValue> attributes) {
      this.attributes = attributes;
      return this;
    }

    /**
     * Builds the {@code BranchKeyIdRequest}.
     *
     * @throws NullPointerException if {@code attributes} is unset
     */
    public BranchKeyIdRequest build() {
      return new BranchKeyIdRequest(this);
    }
  }
}
