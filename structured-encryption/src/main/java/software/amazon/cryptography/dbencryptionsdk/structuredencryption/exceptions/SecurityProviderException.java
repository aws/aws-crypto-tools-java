// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * A cryptographic primitive failed or is unavailable in this JVM, for example AES-GCM, HKDF,
 * HMAC, SHA-384 or ECDSA. The cause is the primitive's own exception, or the materials manager's
 * exception when the primitive failed inside the materials manager.
 */
public final class SecurityProviderException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private SecurityProviderException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link SecurityProviderException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, SecurityProviderException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public SecurityProviderException build() {
      return new SecurityProviderException(this);
    }
  }
}
