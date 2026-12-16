// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * The caller's input is invalid: the schema, the paths, the namespace, or a size limit; or the
 * materials manager rejected the request it was given.
 */
public final class ValidationException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private ValidationException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link ValidationException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, ValidationException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ValidationException build() {
      return new ValidationException(this);
    }
  }
}
