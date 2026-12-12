// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * A component the caller implemented, such as a keyring under an MPL multi keyring or materials
 * manager, reported its own failure with the MPL's {@code CustomComponentException}. That exception
 * is the cause.
 */
public final class CustomComponentException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private CustomComponentException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link CustomComponentException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, CustomComponentException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public CustomComponentException build() {
      return new CustomComponentException(this);
    }
  }
}
