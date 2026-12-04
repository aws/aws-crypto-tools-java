// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** See {@link ErrorKind#INCORRECT_DATA_KEY}. */
public final class IncorrectDataKeyException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  public IncorrectDataKeyException(String message) {
    super(message, null);
  }

  public IncorrectDataKeyException(String message, Throwable cause) {
    super(message, cause);
  }

  /** With the AWS service and the resource the failure is about; either may be null. */
  public IncorrectDataKeyException(String message, Throwable cause, Service service, Resource resource) {
    super(message, cause, service, resource);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.INCORRECT_DATA_KEY;
  }
}
