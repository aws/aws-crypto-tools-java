// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.List;

/**
 * A component that you implemented, such as a keyring, materials manager, key store or branch key
 * ID supplier, failed with an exception of its own, which is the cause; reach it with {@link
 * #findCause(Class)}. The message of an exception from your own component is copied as it is, so
 * don't put anything in it that a caller who logs this exception must not see.
 *
 * <p>{@link #resource()} names the component: a {@link KeyringResource} for a keyring, a {@link
 * BranchKeyResource} for the beacon key a beacon key store was reading, and a {@link
 * CustomComponentResource} for a materials manager, an item branch key ID supplier, a beacon key
 * cache, or a beacon key store asked for its name. A key store, cache or client supplier that you
 * configure on one of the Material Providers Library's keyrings is called by that keyring, not by
 * the DB-ESDK, so its failure names no component.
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
    Builder failures(List<? extends DynamoDbEncryptionException> failures);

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
    public Builder failures(List<? extends DynamoDbEncryptionException> failures) {
      setFailures(failures);
      return this;
    }

    @Override
    public CustomComponentException build() {
      return new CustomComponentException(this);
    }
  }
}
