// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/**
 * A request the materials manager sent to AWS got no answer: it could not be sent, or its response
 * was not received.
 */
public final class NoResponseException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private NoResponseException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link NoResponseException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, NoResponseException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public NoResponseException build() {
      return new NoResponseException(this);
    }
  }
}
