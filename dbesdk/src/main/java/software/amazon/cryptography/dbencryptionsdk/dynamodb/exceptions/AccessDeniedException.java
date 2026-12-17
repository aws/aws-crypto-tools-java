// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * AWS denied a call made for this operation, such as AWS KMS refusing the keyring access to a KMS
 * key, or DynamoDB refusing access to the key store table. {@link #resource()} says what was
 * denied.
 */
public final class AccessDeniedException extends DynamoDbEncryptionException {

  private static final long serialVersionUID = 1L;

  // The error codes with which AWS KMS and DynamoDB reject the request's credentials rather than
  // its access to a resource: an unknown access key, a wrong secret key or a malformed signature,
  // no credentials on the request, or an expired session token.
  private static final Set<String> CREDENTIALS_ERROR_CODES =
      Collections.unmodifiableSet(
          new HashSet<>(
              Arrays.asList(
                  "UnrecognizedClientException",
                  "InvalidSignatureException",
                  "IncompleteSignature",
                  "IncompleteSignatureException",
                  "MissingAuthenticationTokenException",
                  "ExpiredTokenException")));

  private AccessDeniedException(DynamoDbEncryptionException.BuilderImpl builder) {
    super(builder);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.ACCESS_DENIED;
  }

  /**
   * Whether AWS rejected the credentials themselves, because they are expired or invalid, rather
   * than denying them access to {@link #resource()}. Read from {@link #errorCode()}.
   */
  public boolean isCredentials() {
    return errorCode().map(CREDENTIALS_ERROR_CODES::contains).orElse(false);
  }

  /** A builder with no message, cause or service details. */
  public static Builder builder() {
    return new BuilderImpl();
  }

  /** Builds an exception of this kind. */
  public interface Builder extends DynamoDbEncryptionException.Builder {
    @Override
    Builder message(String message);

    @Override
    Builder cause(Throwable cause);

    @Override
    Builder service(Service service);

    @Override
    Builder resource(Resource resource);

    @Override
    Builder retryKind(RetryKind retryKind);

    @Override
    Builder failures(List<? extends DynamoDbEncryptionException> failures);

    @Override
    AccessDeniedException build();
  }

  private static final class BuilderImpl extends DynamoDbEncryptionException.BuilderImpl
      implements Builder {

    @Override
    public Builder message(String message) {
      setMessage(message);
      return this;
    }

    @Override
    public Builder cause(Throwable cause) {
      setCause(cause);
      return this;
    }

    @Override
    public Builder service(Service service) {
      setService(service);
      return this;
    }

    @Override
    public Builder resource(Resource resource) {
      setResource(resource);
      return this;
    }

    @Override
    public Builder retryKind(RetryKind retryKind) {
      setRetryKind(retryKind);
      return this;
    }

    @Override
    public Builder failures(List<? extends DynamoDbEncryptionException> failures) {
      setFailures(failures);
      return this;
    }

    @Override
    public AccessDeniedException build() {
      return new AccessDeniedException(this);
    }
  }
}
