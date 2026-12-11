// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/**
 * See {@link ErrorKind#THROTTLING}. Retryable with {@link RetryKind#THROTTLING} whatever the cause, unless the builder
 * sets another retry kind.
 */
public final class ThrottlingException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private ThrottlingException(Builder builder) {
    super(builder);
  }

  public ThrottlingException(String message) {
    this(builder().message(message));
  }

  public ThrottlingException(String message, Throwable cause) {
    this(builder().message(message).cause(cause));
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public ThrottlingException(String message, Throwable cause, Service service, Resource resource) {
    this(builder().message(message).cause(cause).service(service).resource(resource));
  }

  /** A builder for a {@link ThrottlingException}. */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.THROTTLING;
  }

  /** Builds a {@link ThrottlingException}. */
  public static final class Builder extends AbstractBuilder<Builder, ThrottlingException> {

    private Builder() {
      super(RetryKind.THROTTLING);
    }

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ThrottlingException build() {
      return new ThrottlingException(this);
    }
  }
}
