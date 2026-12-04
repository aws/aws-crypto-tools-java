// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

/**
 * The item has neither {@code aws_dbe_head} nor {@code aws_dbe_foot}, so the DB-ESDK did not write
 * it, and the table's plaintext policy does not allow reading plaintext items.
 */
public final class MissingEncryptionAttributesException extends DynamoDbEncryptionException {

  private static final long serialVersionUID = 1L;

  private MissingEncryptionAttributesException(DynamoDbEncryptionException.BuilderImpl builder) {
    super(builder);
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
    Builder awsErrorCode(String awsErrorCode);

    @Override
    Builder requestId(String requestId);

    @Override
    Builder retryable(boolean retryable);

    @Override
    MissingEncryptionAttributesException build();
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
    public Builder awsErrorCode(String awsErrorCode) {
      setAwsErrorCode(awsErrorCode);
      return this;
    }

    @Override
    public Builder requestId(String requestId) {
      setRequestId(requestId);
      return this;
    }

    @Override
    public Builder retryable(boolean retryable) {
      setRetryable(retryable);
      return this;
    }

    @Override
    public MissingEncryptionAttributesException build() {
      return new MissingEncryptionAttributesException(this);
    }
  }
}
