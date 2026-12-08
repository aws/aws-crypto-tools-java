// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;

/**
 * Parent of the DB-ESDK's exception kinds. Unchecked, with one subclass per {@link ErrorKind};
 * test the subclass or switch on {@link #kind()}, never parse the message, which can change in
 * any release.
 *
 * <p>{@code catch (DynamoDbEncryptionException e)} catches these kinds without also catching
 * unrelated bugs such as a {@link NullPointerException}.
 *
 * <p>The cause is the original exception that none of the encryption libraries created: the AWS
 * SDK exception AWS returned, a Java cryptography (JCE) exception, or an exception that a component
 * you implemented threw; or none. A failure in a library the DB-ESDK calls, such as the Material
 * Providers Library or StructuredEncryption, is reported as the DB-ESDK exception of the same kind,
 * with that library's exception attached as a suppressed exception, for logs, and its details
 * copied into this exception's own types: {@link #service()}, {@link #resource()} and {@link
 * #retryKind()}. {@link #errorCode()} and {@link #requestId()} are read from the AWS SDK exception
 * among the causes. Each accessor returns an empty {@code Optional} when the failure doesn't carry
 * that detail.
 *
 * <p>When a keyring tried several encrypted data keys, or a multi keyring several keyrings, and
 * every attempt failed, {@link #failures()} lists each attempt as a DB-ESDK exception of its own
 * kind, and the exception thrown has: the kind of the first retryable attempt, if any is
 * retryable; otherwise the kind all the attempts share, if they share one; otherwise the first
 * kind present in a fixed priority order that starts with {@link ErrorKind#ACCESS_DENIED}. Its
 * details and cause are that attempt's. Which kind several attempts resolve to can change in a
 * minor release.
 */
public abstract class DynamoDbEncryptionException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final RetryKind retryKind;
  private final List<DynamoDbEncryptionException> failures;

  // Package-private: the subclasses are the kinds, and only this package defines them.
  DynamoDbEncryptionException(BuilderImpl builder) {
    this(builder, isLibraryException(builder.cause));
  }

  private DynamoDbEncryptionException(BuilderImpl builder, boolean causeIsLibraryException) {
    super(builder.message, causeIsLibraryException ? builder.cause.getCause() : builder.cause);
    if (causeIsLibraryException) {
      addSuppressed(builder.cause);
    }
    this.service = builder.service;
    this.resource = builder.resource;
    this.retryKind = builder.retryKind;
    this.failures = builder.failures;
  }

  // An exception one of the encryption libraries created. Its cause is already the outside
  // exception or none: the DB-ESDK's and the MPL's constructors take their cause this way, and
  // StructuredEncryption does when it converts an MPL exception.
  private static boolean isLibraryException(Throwable cause) {
    return (
      cause instanceof DynamoDbEncryptionException ||
      cause instanceof StructuredEncryptionException ||
      cause instanceof MaterialProvidersException
    );
  }

  /** The kind of failure; each kind has exactly one exception class. */
  public abstract ErrorKind kind();

  /** The AWS service that failed or answered with the failure. */
  public Optional<Service> service() {
    return Optional.ofNullable(service);
  }

  /**
   * What the failure is about, such as a KMS key or a key store table. Test it with {@code
   * instanceof}.
   */
  public Optional<Resource> resource() {
    return Optional.ofNullable(resource);
  }

  /**
   * The error code AWS returned, such as {@code InvalidCiphertextException}, read from the first
   * AWS SDK service exception among the causes. Empty when AWS didn't answer, and when it answered
   * with no error code.
   */
  public Optional<String> errorCode() {
    return findCause(AwsServiceException.class)
      .map(AwsServiceException::awsErrorDetails)
      .map(AwsErrorDetails::errorCode);
  }

  /**
   * The AWS request ID of the failed call, read from the first AWS SDK service exception among the
   * causes.
   */
  public Optional<String> requestId() {
    return findCause(AwsServiceException.class).map(AwsServiceException::requestId);
  }

  /**
   * Whether repeating the same operation later might succeed: true when a failure behind this one
   * is retryable, such as a throttled or unanswered AWS call, including one of several keyring
   * attempts. False when the thread was interrupted, because a retry would lose the cancellation.
   */
  public boolean isRetryable() {
    return retryKind != null;
  }

  /**
   * Why repeating the operation later might succeed, such as {@link RetryKind#THROTTLING}; empty
   * exactly when {@link #isRetryable()} is false.
   */
  public Optional<RetryKind> retryKind() {
    return Optional.ofNullable(retryKind);
  }

  /**
   * Every attempt that failed behind this exception, in the order tried, each as the DB-ESDK
   * exception of its own kind; for example each encrypted data key a keyring, or each keyring a
   * multi keyring, tried while decrypting an item. Attempts nested inside one another are listed
   * in place, so the list is flat. Empty when the failure was not a set of attempts.
   */
  public List<DynamoDbEncryptionException> failures() {
    return failures;
  }

  /**
   * The first exception of {@code type} among this exception's causes, following {@link
   * #getCause()} down the chain, without searching suppressed exceptions; for example the AWS SDK exception AWS returned, or the exception a
   * component you implemented threw.
   */
  public <T extends Throwable> Optional<T> findCause(Class<T> type) {
    Objects.requireNonNull(type, "type");
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    for (Throwable cause = getCause(); cause != null && seen.add(cause); cause = cause.getCause()) {
      if (type.isInstance(cause)) {
        return Optional.of(type.cast(cause));
      }
    }
    return Optional.empty();
  }

  /** Builds one kind of {@link DynamoDbEncryptionException}; each kind narrows the return types. */
  public interface Builder {
    /** The detail message, for logs; don't parse it. */
    Builder message(String message);

    /**
     * The failure that led to this one, such as the AWS SDK exception AWS returned; {@link
     * DynamoDbEncryptionException#errorCode()} and {@link DynamoDbEncryptionException#requestId()}
     * are read from it. An exception from the DB-ESDK, StructuredEncryption or the Material
     * Providers Library is attached as a suppressed exception instead, and its cause becomes this
     * exception's cause.
     */
    Builder cause(Throwable cause);

    /** Sets {@link DynamoDbEncryptionException#service()}. */
    Builder service(Service service);

    /** Sets {@link DynamoDbEncryptionException#resource()}. */
    Builder resource(Resource resource);

    /**
     * Sets {@link DynamoDbEncryptionException#retryKind()}; null, the default, makes the exception
     * not retryable.
     */
    Builder retryKind(RetryKind retryKind);

    /** Sets {@link DynamoDbEncryptionException#failures()}; empty by default. */
    Builder failures(List<? extends DynamoDbEncryptionException> failures);

    DynamoDbEncryptionException build();
  }

  abstract static class BuilderImpl {

    private String message;
    private Throwable cause;
    private Service service;
    private Resource resource;
    private RetryKind retryKind;
    private List<DynamoDbEncryptionException> failures = Collections.emptyList();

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

    void setRetryKind(RetryKind retryKind) {
      this.retryKind = retryKind;
    }

    void setFailures(List<? extends DynamoDbEncryptionException> failures) {
      this.failures = List.copyOf(failures);
    }
  }
}
