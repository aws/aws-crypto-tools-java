// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * An invariant StructuredEncryption guarantees did not hold, or the materials manager reported a
 * failure of its own invariants.
 */
public final class InternalException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private InternalException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link InternalException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, InternalException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public InternalException build() {
      return new InternalException(this);
    }
  }
}
