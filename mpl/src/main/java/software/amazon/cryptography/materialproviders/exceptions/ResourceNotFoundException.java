// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** See {@link ErrorKind#RESOURCE_NOT_FOUND}. */
public final class ResourceNotFoundException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  public ResourceNotFoundException(String message) {
    super(message, null);
  }

  public ResourceNotFoundException(String message, Throwable cause) {
    super(message, cause);
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public ResourceNotFoundException(String message, Throwable cause, Service service, Resource resource) {
    super(message, cause, service, resource);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.RESOURCE_NOT_FOUND;
  }
}
