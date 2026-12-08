// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.List;

/**
 * A configuration you built is invalid, such as a schema, a table configuration or a beacon
 * configuration. Fix the configuration; it fails the same way every time.
 */
public final class InvalidConfigurationException extends ValidationException {

  private static final long serialVersionUID = 1L;

  private InvalidConfigurationException(DynamoDbEncryptionException.BuilderImpl builder) {
    super(builder);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.INVALID_CONFIGURATION;
  }

  /** A builder with no message, cause or service details. */
  public static Builder builder() {
    return new BuilderImpl();
  }

  /** Builds an exception of this kind. */
  public interface Builder extends ValidationException.Builder {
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
    InvalidConfigurationException build();
  }

  private static final class BuilderImpl
    extends DynamoDbEncryptionException.BuilderImpl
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
    public InvalidConfigurationException build() {
      return new InvalidConfigurationException(this);
    }
  }
}
