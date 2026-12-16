// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * The materials passed in cannot be used: no data key, an algorithm suite that is not a DBE suite,
 * or an encryption context or data keys the header cannot hold; or the materials manager reported
 * materials that break their invariants.
 */
public final class InvalidMaterialsException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private InvalidMaterialsException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link InvalidMaterialsException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, InvalidMaterialsException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public InvalidMaterialsException build() {
      return new InvalidMaterialsException(this);
    }
  }
}
