// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

/**
 * A stored item failed a cryptographic check: its header commitment, a recipient tag, its
 * signature, the decryption of an encrypted attribute or of its data key, or its encryption context.
 * The item was changed after it was written, the table's schema no longer matches the one it was
 * written with, or the keyring has the wrong key under the item's key name. Retrying the same item
 * fails the same way, unless {@link #isRetryable()} says another keyring attempt failed in a way
 * that a retry might get past.
 */
public final class VerificationFailedException extends DynamoDbEncryptionException {

  private static final long serialVersionUID = 1L;

  private VerificationFailedException(DynamoDbEncryptionException.BuilderImpl builder) {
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
    VerificationFailedException build();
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
    public VerificationFailedException build() {
      return new VerificationFailedException(this);
    }
  }
}
