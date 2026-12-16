// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * An AWS service the materials manager called, or the cache in front of it, asked the caller to
 * slow down.
 */
public final class ThrottlingException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private ThrottlingException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link ThrottlingException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, ThrottlingException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ThrottlingException build() {
      return new ThrottlingException(this);
    }
  }
}
