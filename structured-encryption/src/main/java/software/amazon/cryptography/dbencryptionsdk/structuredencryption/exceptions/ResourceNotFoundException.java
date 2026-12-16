// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/** A KMS key, key store table or branch key the materials manager needed does not exist. */
public final class ResourceNotFoundException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private ResourceNotFoundException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link ResourceNotFoundException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, ResourceNotFoundException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ResourceNotFoundException build() {
      return new ResourceNotFoundException(this);
    }
  }
}
