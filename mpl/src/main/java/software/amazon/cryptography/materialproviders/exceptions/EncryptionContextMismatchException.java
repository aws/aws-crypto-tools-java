// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/** See {@link ErrorKind#ENCRYPTION_CONTEXT_MISMATCH}. */
public final class EncryptionContextMismatchException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private EncryptionContextMismatchException(Builder builder) {
    super(builder);
  }

  public EncryptionContextMismatchException(String message) {
    this(builder().message(message));
  }

  /** With {@code cause}, which sets the retry kind as {@link Builder#cause} does. */
  public EncryptionContextMismatchException(String message, Throwable cause) {
    this(builder().message(message).cause(cause));
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public EncryptionContextMismatchException(
      String message, Throwable cause, Service service, Resource resource) {
    this(builder().message(message).cause(cause).service(service).resource(resource));
  }

  /** A builder for an {@link EncryptionContextMismatchException}. */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.ENCRYPTION_CONTEXT_MISMATCH;
  }

  /** Builds an {@link EncryptionContextMismatchException}. */
  public static final class Builder
      extends AbstractBuilder<Builder, EncryptionContextMismatchException> {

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
    public EncryptionContextMismatchException build() {
      return new EncryptionContextMismatchException(this);
    }
  }
}
