// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * An AWS service call the materials manager made failed or returned an unexpected answer, such as
 * an AWS KMS call a keyring made.
 */
public final class ServiceException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private ServiceException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link ServiceException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, ServiceException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ServiceException build() {
      return new ServiceException(this);
    }
  }
}
