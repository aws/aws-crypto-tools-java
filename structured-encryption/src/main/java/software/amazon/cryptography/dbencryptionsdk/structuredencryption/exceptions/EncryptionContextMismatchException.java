// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * The materials manager found that the encryption context stored in the record's header disagrees
 * with the one reproduced on decrypt. The materials manager's exception is the cause.
 */
public final class EncryptionContextMismatchException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private EncryptionContextMismatchException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds an {@link EncryptionContextMismatchException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, EncryptionContextMismatchException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public EncryptionContextMismatchException build() {
      return new EncryptionContextMismatchException(this);
    }
  }
}
