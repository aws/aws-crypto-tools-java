// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/**
 * An argument or configuration value is invalid, including an AWS client's configuration, such as a
 * missing Region. Fix the input; retrying cannot help.
 *
 * <p>See {@link ErrorKind#VALIDATION}.
 */
public final class ValidationException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  public ValidationException(String message) {
    this(builder().message(message));
  }

  public ValidationException(String message, Throwable cause) {
    this(builder().message(message).cause(cause));
  }

  private ValidationException(Builder b) {
    super(b);
  }

  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.VALIDATION;
  }

  /** Builds a {@link ValidationException}. Every setting is optional. */
  public static final class Builder extends AbstractBuilder<Builder, ValidationException> {

    private Builder() {
      super(null);
    }

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ValidationException build() {
      return new ValidationException(this);
    }
  }
}
