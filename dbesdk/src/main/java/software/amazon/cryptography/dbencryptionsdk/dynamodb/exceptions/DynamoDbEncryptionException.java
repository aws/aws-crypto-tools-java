// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

/**
 * Parent of the DB-ESDK's exception kinds. Unchecked, with one subclass per kind of failure;
 * branch on the subclass, never on the message, which can change in any release.
 *
 * <p>{@code catch (DynamoDbEncryptionException e)} catches these kinds without also catching
 * unrelated bugs such as a {@link NullPointerException}.
 *
 * <p>A failure in a library the DB-ESDK calls, such as the Material Providers Library or
 * StructuredEncryption, is reported as the DB-ESDK exception of the same kind, with that library's
 * exception as the cause and its details copied: {@link #service()}, {@link #resource()}, {@link
 * #awsErrorCode()} and {@link #requestId()}. Each is null when the failure doesn't carry it. When
 * a keyring tried several keys and every attempt failed, the kind is that of the attempt most
 * likely to need action.
 */
public abstract class DynamoDbEncryptionException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final String awsErrorCode;
  private final String requestId;
  private final boolean retryable;

  // Package-private: the subclasses are the kinds, and only this package defines them.
  DynamoDbEncryptionException(BuilderImpl builder) {
    super(builder.message, builder.cause);
    this.service = builder.service;
    this.resource = builder.resource;
    this.awsErrorCode = builder.awsErrorCode;
    this.requestId = builder.requestId;
    this.retryable = builder.retryable;
  }

  /** The AWS service that failed or answered with the failure; null when unknown. */
  public Service service() {
    return service;
  }

  /**
   * What the failure is about, such as a KMS key or a key store table; null when unknown. Test it
   * with {@code instanceof}.
   */
  public Resource resource() {
    return resource;
  }

  /**
   * The error code AWS returned, such as {@code InvalidCiphertextException}; null when the service
   * gave none, including when it answered but the answer was invalid.
   */
  public String awsErrorCode() {
    return awsErrorCode;
  }

  /** The AWS request ID of the failed call; null when unknown. */
  public String requestId() {
    return requestId;
  }

  /**
   * Whether repeating the same operation later might succeed: true when a failure behind this one
   * is retryable, such as a throttled or unanswered AWS call, including one of several keyring
   * attempts. False when the thread was interrupted, because a retry would lose the cancellation.
   */
  public boolean isRetryable() {
    return retryable;
  }

  /** Builds one kind of {@link DynamoDbEncryptionException}; each kind narrows the return types. */
  public interface Builder {
    /** The detail message, for logs; don't parse it. */
    Builder message(String message);

    /** The failure that led to this one, such as an exception from a library the DB-ESDK calls. */
    Builder cause(Throwable cause);

    /** Sets {@link DynamoDbEncryptionException#service()}. */
    Builder service(Service service);

    /** Sets {@link DynamoDbEncryptionException#resource()}. */
    Builder resource(Resource resource);

    /** Sets {@link DynamoDbEncryptionException#awsErrorCode()}. */
    Builder awsErrorCode(String awsErrorCode);

    /** Sets {@link DynamoDbEncryptionException#requestId()}. */
    Builder requestId(String requestId);

    /** Sets {@link DynamoDbEncryptionException#isRetryable()}; false unless set. */
    Builder retryable(boolean retryable);

    DynamoDbEncryptionException build();
  }

  abstract static class BuilderImpl {

    private String message;
    private Throwable cause;
    private Service service;
    private Resource resource;
    private String awsErrorCode;
    private String requestId;
    private boolean retryable;

    void setMessage(String message) {
      this.message = message;
    }

    void setCause(Throwable cause) {
      this.cause = cause;
    }

    void setService(Service service) {
      this.service = service;
    }

    void setResource(Resource resource) {
      this.resource = resource;
    }

    void setAwsErrorCode(String awsErrorCode) {
      this.awsErrorCode = awsErrorCode;
    }

    void setRequestId(String requestId) {
      this.requestId = requestId;
    }

    void setRetryable(boolean retryable) {
      this.retryable = retryable;
    }
  }
}
