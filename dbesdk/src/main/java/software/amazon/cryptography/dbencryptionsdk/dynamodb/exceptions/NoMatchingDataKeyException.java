// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Collections;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * The keyring found no encrypted data key on the item that it can decrypt, usually because the item
 * was encrypted for other keys. A malformed encrypted data key under one of the keyring's keys is
 * reported the same way.
 */
public final class NoMatchingDataKeyException extends DynamoDbEncryptionException {

  private static final long serialVersionUID = 1L;

  private final List<EncryptedDataKeyDescription> encryptedDataKeys;

  private NoMatchingDataKeyException(BuilderImpl builder) {
    super(builder);
    this.encryptedDataKeys = builder.encryptedDataKeys;
  }

  /**
   * The encrypted data keys of the item that could not be decrypted, as its header describes them,
   * so you can tell which keys the item was encrypted for. Empty when the failure is not about one
   * item, or when the item's header does not describe its keys.
   */
  public List<EncryptedDataKeyDescription> encryptedDataKeys() {
    return encryptedDataKeys;
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.NO_MATCHING_DATA_KEY;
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

    /** Sets {@link NoMatchingDataKeyException#encryptedDataKeys()}; empty when not set. */
    Builder encryptedDataKeys(List<EncryptedDataKeyDescription> encryptedDataKeys);

    @Override
    NoMatchingDataKeyException build();
  }

  private static final class BuilderImpl
    extends DynamoDbEncryptionException.BuilderImpl
    implements Builder {

    private List<EncryptedDataKeyDescription> encryptedDataKeys = Collections.emptyList();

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
    public Builder encryptedDataKeys(List<EncryptedDataKeyDescription> encryptedDataKeys) {
      this.encryptedDataKeys = ImmutableCopies.list(encryptedDataKeys);
      return this;
    }

    @Override
    public NoMatchingDataKeyException build() {
      return new NoMatchingDataKeyException(this);
    }
  }
}
