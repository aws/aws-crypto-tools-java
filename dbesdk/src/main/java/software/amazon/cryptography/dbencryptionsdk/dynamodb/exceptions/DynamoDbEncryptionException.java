// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * Parent of the DB-ESDK's exception kinds. Unchecked, with one subclass per {@link ErrorKind};
 * test the subclass or switch on {@link #kind()}, never parse the message, which can change in
 * any release.
 *
 * <p>{@code catch (DynamoDbEncryptionException e)} catches these kinds without also catching
 * unrelated bugs such as a {@link NullPointerException}.
 *
 * <p>The cause is the exception this one was made from, as the AWS SDK for Java v2 sets it, and
 * each cause keeps its own, so a printed stack trace goes down to where the failure started. A
 * failure in a library the DB-ESDK calls, such as StructuredEncryption or the Material Providers
 * Library (MPL), is reported as the DB-ESDK exception of the same kind, with that library's
 * exception as the cause. For example, AWS KMS denying access while an item is decrypted arrives
 * as this library's {@link AccessDeniedException}, caused by a StructuredEncryption exception,
 * caused by MPL exceptions, caused by the AWS SDK's {@code KmsException}.
 *
 * <p>An exception made from another library's exception has that exception's message. The message
 * of an exception from your own component, and the text an AWS service returned, are copied as they
 * are, so whatever they say reaches this exception or the entry of {@link #failures()} made from it.
 * The AWS SDK's own additions, such as the status code and the attempt count, stay in the message
 * of the SDK exception, the last cause. This exception's
 * accessors, and the messages the DB-ESDK writes itself, carry no key material, plaintext or item
 * values.
 *
 * <p>The details a caller acts on are this exception's accessors: {@link #service()}, {@link
 * #resource()} and {@link #retryKind()}, copied from the level below, and {@link #errorCode()} and
 * {@link #requestId()}, read from the AWS SDK exception behind the failure; for several attempts,
 * see below. Each returns an empty
 * {@code Optional} when the failure doesn't carry that detail. To reach a particular exception
 * below, such as one that a component you implemented threw, call {@link #findCause} with its
 * class.
 *
 * <p>When a keyring tried several encrypted data keys, or a multi keyring several keyrings, and
 * every attempt failed, {@link #failures()} lists each attempt as a DB-ESDK exception of its own
 * kind, and the exception thrown has: the kind of the first retryable attempt, if any is
 * retryable; otherwise the kind all the attempts share, if they share one; otherwise the first
 * kind present in a fixed priority order that starts with {@link ErrorKind#ACCESS_DENIED}. Its
 * {@link #retryKind()} is that of the attempt that decided the kind (the first retryable one, or
 * the first of the chosen kind), so for a failure the DB-ESDK reports, {@link #retryable()} is
 * true exactly when an attempt is retryable. {@link #service()}, {@link #resource()}, {@link #errorCode()} and {@link
 * #requestId()} have a value only when every attempt has the same one. Several attempts are not in
 * the cause chain: the MPL keeps them as suppressed exceptions, so read them through {@link
 * #failures()}. Which kind several attempts resolve to can change in a minor release.
 */
public abstract class DynamoDbEncryptionException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final RetryKind retryKind;
  private final List<DynamoDbEncryptionException> failures;

  // Package-private: the subclasses are the kinds, and only this package defines them.
  DynamoDbEncryptionException(BuilderImpl builder) {
    super(builder.message, builder.cause);
    this.service = builder.service;
    this.resource = builder.resource;
    this.retryKind = builder.retryKind;
    this.failures = builder.failures;
  }

  /** The kind of failure; each kind has exactly one exception class. */
  public abstract ErrorKind kind();

  /**
   * The AWS service that failed or answered with the failure. For a failure made of {@link
   * #failures()}, the service every attempt has, or empty when they differ.
   */
  public Optional<Service> service() {
    if (!failures.isEmpty()) {
      return shared(failures, DynamoDbEncryptionException::service);
    }
    return Optional.ofNullable(service);
  }

  /**
   * What the failure is about, such as a KMS key or a key store table. Test it with {@code
   * instanceof}. For a failure in a component you implemented, the resource its exception names,
   * or else the keyring ({@link KeyringResource}), the beacon key a key store was reading ({@link
   * BranchKeyResource}), or the component itself ({@link CustomComponentResource}). For a failure
   * made of {@link #failures()}, the resource every attempt has, or empty when they differ.
   */
  public Optional<Resource> resource() {
    if (!failures.isEmpty()) {
      return shared(failures, DynamoDbEncryptionException::resource);
    }
    return Optional.ofNullable(resource);
  }

  /**
   * The error code AWS returned, such as {@code InvalidCiphertextException}, read from the first
   * AWS SDK service exception in the cause chain. Empty when AWS didn't answer, and when it answered
   * with no error code. For a failure made of {@link #failures()}, the code every attempt has, or
   * empty when they differ.
   */
  public Optional<String> errorCode() {
    if (!failures.isEmpty()) {
      return shared(failures, DynamoDbEncryptionException::errorCode);
    }
    return findCause(AwsServiceException.class)
      .map(AwsServiceException::awsErrorDetails)
      .map(AwsErrorDetails::errorCode);
  }

  /**
   * The AWS request ID of the failed call, read from the first AWS SDK service exception in the
   * cause chain. For a failure made of {@link #failures()}, the ID every attempt has, or empty when
   * they differ.
   */
  public Optional<String> requestId() {
    if (!failures.isEmpty()) {
      return shared(failures, DynamoDbEncryptionException::requestId);
    }
    return findCause(AwsServiceException.class).map(AwsServiceException::requestId);
  }

  // The value every attempt has: empty when any attempt has none or a different one.
  private static <T> Optional<T> shared(
    List<DynamoDbEncryptionException> attempts,
    Function<DynamoDbEncryptionException, Optional<T>> detail
  ) {
    Optional<T> first = detail.apply(attempts.get(0));
    for (int i = 1; i < attempts.size() && first.isPresent(); i++) {
      if (!first.equals(detail.apply(attempts.get(i)))) {
        return Optional.empty();
      }
    }
    return first;
  }

  /**
   * Whether repeating the same operation later might succeed: true when a failure behind this one
   * is retryable, such as a throttled or unanswered AWS call, including one of several keyring
   * attempts. False when the thread was interrupted, because a retry would lose the cancellation.
   */
  public boolean retryable() {
    return retryKind != null;
  }

  /**
   * Why repeating the operation later might succeed, such as {@link RetryKind#THROTTLING}; empty
   * exactly when {@link #retryable()} is false.
   */
  public Optional<RetryKind> retryKind() {
    return Optional.ofNullable(retryKind);
  }

  /**
   * Every attempt that failed behind this exception, in the order tried, each as the DB-ESDK
   * exception of its own kind; for example each encrypted data key a keyring, or each keyring a
   * multi keyring, tried while decrypting an item. Attempts nested inside one another are listed
   * in place, in one list. Empty when the failure was not a set of attempts.
   */
  public List<DynamoDbEncryptionException> failures() {
    return failures;
  }

  /**
   * The first exception of {@code type} in this exception's cause chain, following {@link
   * #getCause()} down, without searching suppressed exceptions; for example the AWS SDK exception
   * AWS returned, or the exception a component you implemented threw.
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
     * The exception that caused this one, stored as given, as the AWS SDK's {@code
     * SdkException.Builder.cause} does. {@link DynamoDbEncryptionException#errorCode()} and {@link
     * DynamoDbEncryptionException#requestId()} are read from the AWS SDK exception in its chain.
     */
    Builder cause(Throwable cause);

    /**
     * Sets {@link DynamoDbEncryptionException#service()}. Not used when {@link #failures} is set:
     * the service is then the one every attempt has.
     */
    Builder service(Service service);

    /**
     * Sets {@link DynamoDbEncryptionException#resource()}. Not used when {@link #failures} is set:
     * the resource is then the one every attempt has.
     */
    Builder resource(Resource resource);

    /**
     * Sets {@link DynamoDbEncryptionException#retryKind()}; null, the default, makes the exception
     * not retryable.
     */
    Builder retryKind(RetryKind retryKind);

    /**
     * Sets {@link DynamoDbEncryptionException#failures()}; empty by default. When set, the
     * exception's service, resource, error code and request ID are the ones every attempt has; its
     * retry kind is still the one {@link #retryKind} sets.
     */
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
      this.failures = ImmutableCopies.list(failures);
    }
  }
}
