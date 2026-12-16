// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * The stored record failed verification: its schema changed since it was written, or the key
 * commitment, a recipient tag, the signature, or a field's AES-GCM tag did not match. Also thrown
 * when the materials manager throws a cryptographic failure caused by a rejected AES-GCM tag; its
 * exception is then the cause.
 */
public final class VerificationFailedException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private VerificationFailedException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link VerificationFailedException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, VerificationFailedException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public VerificationFailedException build() {
      return new VerificationFailedException(this);
    }
  }
}
