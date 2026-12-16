// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/**
 * See {@link ErrorKind#CRYPTOGRAPHIC}. The cause tells a failed check (no cause, a rejected AES-GCM
 * tag, or an RSA ciphertext the key does not produce) from a provider that could not run the
 * operation (another JCA or Bouncy Castle exception).
 */
public final class CryptographicException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private CryptographicException(Builder builder) {
    super(builder);
  }

  public CryptographicException(String message) {
    this(builder().message(message));
  }

  /** With {@code cause}, which sets the retry kind as {@link Builder#cause} does. */
  public CryptographicException(String message, Throwable cause) {
    this(builder().message(message).cause(cause));
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public CryptographicException(
      String message, Throwable cause, Service service, Resource resource) {
    this(builder().message(message).cause(cause).service(service).resource(resource));
  }

  /** A builder for a {@link CryptographicException}. */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.CRYPTOGRAPHIC;
  }

  /** Builds a {@link CryptographicException}. */
  public static final class Builder extends AbstractBuilder<Builder, CryptographicException> {

    private boolean retryKindSet;

    private Builder() {
      super(null);
    }

    /**
     * Unless {@link #retryKind} set one, the retry kind becomes that of the first AWS SDK exception
     * among {@code cause}, its causes and its suppressed exceptions, by the AWS SDK's default retry
     * rules, or the class's default (none) when there is none.
     */
    @Override
    public Builder cause(Throwable cause) {
      super.cause(cause);
      if (!retryKindSet) {
        this.retryKind = AwsErrors.retryKindOf(cause, null);
      }
      return this;
    }

    @Override
    public Builder retryKind(RetryKind retryKind) {
      retryKindSet = true;
      return super.retryKind(retryKind);
    }

    @Override
    Builder self() {
      return this;
    }

    @Override
    public CryptographicException build() {
      return new CryptographicException(this);
    }
  }
}
