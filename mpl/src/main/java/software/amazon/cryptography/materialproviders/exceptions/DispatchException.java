// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/** See {@link ErrorKind#DISPATCH}; the AWS SDK exception is the cause. */
public final class DispatchException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private DispatchException(Builder builder) {
    super(builder);
  }

  public DispatchException(String message) {
    this(builder().message(message));
  }

  /** With {@code cause}, which sets the retry kind as {@link Builder#cause} does. */
  public DispatchException(String message, Throwable cause) {
    this(builder().message(message).cause(cause));
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public DispatchException(String message, Throwable cause, Service service, Resource resource) {
    this(builder().message(message).cause(cause).service(service).resource(resource));
  }

  /** A builder for a {@link DispatchException}. */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.DISPATCH;
  }

  /** Builds a {@link DispatchException}. */
  public static final class Builder extends AbstractBuilder<Builder, DispatchException> {

    private boolean retryKindSet;

    private Builder() {
      super(RetryKind.TRANSIENT);
    }

    /**
     * Unless {@link #retryKind} set one, the retry kind becomes that of the first AWS SDK exception among
     * {@code cause}, its causes and its suppressed exceptions, by the AWS SDK's default retry rules, or the class's
     * default ({@link RetryKind#TRANSIENT}) when there is none.
     */
    @Override
    public Builder cause(Throwable cause) {
      super.cause(cause);
      if (!retryKindSet) {
        this.retryKind = AwsErrors.retryKindOf(cause, RetryKind.TRANSIENT);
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
    public DispatchException build() {
      return new DispatchException(this);
    }
  }
}
