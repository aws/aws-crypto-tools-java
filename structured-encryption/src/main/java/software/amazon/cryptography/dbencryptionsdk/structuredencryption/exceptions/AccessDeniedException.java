// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/** AWS denied the materials manager access to a KMS key or a key store table. */
public final class AccessDeniedException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private AccessDeniedException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link AccessDeniedException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, AccessDeniedException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public AccessDeniedException build() {
      return new AccessDeniedException(this);
    }
  }
}
