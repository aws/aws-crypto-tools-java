// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

/** A stored header or footer is malformed: too short, wrong version or flavor, or bad fields. */
public final class MalformedHeaderOrFooterException extends StructuredEncryptionException {

  private static final long serialVersionUID = 1L;

  private MalformedHeaderOrFooterException(Builder builder) {
    super(builder);
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link MalformedHeaderOrFooterException}. */
  public static final class Builder
    extends StructuredEncryptionException.Builder<Builder, MalformedHeaderOrFooterException> {

    private Builder() {}

    @Override
    Builder self() {
      return this;
    }

    @Override
    public MalformedHeaderOrFooterException build() {
      return new MalformedHeaderOrFooterException(this);
    }
  }
}
