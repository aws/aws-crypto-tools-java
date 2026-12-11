// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/** See {@link ErrorKind#RESOURCE_NOT_FOUND}. */
public final class ResourceNotFoundException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private ResourceNotFoundException(Builder builder) {
    super(builder);
  }

  public ResourceNotFoundException(String message) {
    this(builder().message(message));
  }

  /**
   * The retry kind comes from the first AWS SDK exception among {@code cause}, its causes and its suppressed
   * exceptions, by the AWS SDK's default retry rules; with none, it is the class's default.
   */
  public ResourceNotFoundException(String message, Throwable cause) {
    this(builder().message(message).cause(cause).retryKind(AwsErrors.retryKindOf(cause, null)));
  }

  /** With the AWS service and the resource the failure is about; either may be null. Retry kind as above. */
  public ResourceNotFoundException(String message, Throwable cause, Service service, Resource resource) {
    this(builder().message(message).cause(cause).service(service).resource(resource).retryKind(AwsErrors.retryKindOf(cause, null)));
  }

  public static Builder builder() {
    return new Builder();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.RESOURCE_NOT_FOUND;
  }

  /** Builds a {@link ResourceNotFoundException}. */
  public static final class Builder extends AbstractBuilder<Builder, ResourceNotFoundException> {

    private Builder() {
      super(null);
    }

    @Override
    Builder self() {
      return this;
    }

    @Override
    public ResourceNotFoundException build() {
      return new ResourceNotFoundException(this);
    }
  }
}
