// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

/**
 * A component that you implemented, such as a keyring, materials manager, key store or branch key
 * ID supplier, failed with an exception of its own. The cause is that exception; reach it with
 * {@link #findCause(Class)}. {@link #resource()} names the component when the DB-ESDK knows it.
 *
 * <p>A component that throws one of the DB-ESDK's or the Material Providers Library's own exception
 * classes, or lets an AWS SDK exception through, is reported with that failure's kind instead.
 */
public final class CustomComponentException extends DynamoDbEncryptionException {

  private static final long serialVersionUID = 1L;

  private CustomComponentException(DynamoDbEncryptionException.BuilderImpl builder) {
    super(builder);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.CUSTOM_COMPONENT;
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
    CustomComponentException build();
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
    public CustomComponentException build() {
      return new CustomComponentException(this);
    }
  }
}
