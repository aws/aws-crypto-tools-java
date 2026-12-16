// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * The materials manager could not decrypt any of the record's encrypted data keys. The Material
 * Providers Library exception that is the cause lists each failed attempt in its {@code failures()};
 * a single attempt is its cause, and several are suppressed exceptions.
 */
public final class NoMatchingDataKeyException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private NoMatchingDataKeyException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link NoMatchingDataKeyException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, NoMatchingDataKeyException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public NoMatchingDataKeyException build() {
      return new NoMatchingDataKeyException(this);
    }
  }
}
