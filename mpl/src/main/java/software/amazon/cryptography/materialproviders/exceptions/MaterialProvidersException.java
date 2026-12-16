// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.StringJoiner;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;

/**
 * Root of every failure the library reports. It extends {@link RuntimeException}, not the AWS SDK's
 * {@code SdkException}, so {@code catch (SdkException e)} does not catch it.
 *
 * <p>Each {@link ErrorKind} has exactly one final subclass. The constructor is package-private, so
 * no other subclasses exist: catching a class and comparing {@link #kind()} always agree.
 *
 * <p>Accessors that return an {@link Optional} return an empty one when they do not apply.
 *
 * <p>{@link #getMessage()} appends the service, resource, AWS error code, and request ID, when
 * present, to the message the exception was built with, so logs and stack traces show them, for
 * example {@code KMS Decrypt was denied (AWS KMS, KMS key arn:aws:kms:..., AccessDeniedException,
 * Request ID: 6f1c2e9a)}.
 */
public abstract class MaterialProvidersException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final RetryKind retryKind;

  // Package-private: only this package's exception classes, one per ErrorKind, extend this class.
  MaterialProvidersException(AbstractBuilder<?, ?> b) {
    super(b.message, b.cause);
    this.service = b.service;
    this.resource = b.resource;
    this.retryKind = b.retryKind;
  }

  /**
   * The message the exception was built with, followed by whichever of its service, resource, AWS
   * error code, and request ID are present, in that order.
   */
  @Override
  public String getMessage() {
    String message = super.getMessage();
    StringJoiner details = new StringJoiner(", ", "(", ")");
    details.setEmptyValue("");
    if (service != null) {
      details.add(service.toString());
    }
    if (resource != null) {
      details.add(resource.toString());
    }
    errorCode().ifPresent(details::add);
    requestId().ifPresent(id -> details.add("Request ID: " + id));
    if (details.length() == 0) {
      return message;
    }
    return message == null ? details.toString() : message + " " + details;
  }

  /** What the caller should do about the failure. */
  public abstract ErrorKind kind();

  /** The AWS service that failed. */
  public Optional<Service> service() {
    return Optional.ofNullable(service);
  }

  /**
   * What failed: a KMS key, DynamoDB table, branch key, materials cache, keyring, or cryptographic
   * materials manager.
   */
  public Optional<Resource> resource() {
    return Optional.ofNullable(resource);
  }

  /**
   * AWS's error code, such as {@code AccessDeniedException}, read from the first AWS SDK service
   * exception that {@link #findCause} finds. The code is stable and safe to match on, unlike the
   * message.
   */
  public Optional<String> errorCode() {
    return findCause(AwsServiceException.class)
        .map(AwsServiceException::awsErrorDetails)
        .map(AwsErrorDetails::errorCode);
  }

  /**
   * The AWS request ID, for AWS Support, read from the first AWS SDK service exception that {@link
   * #findCause} finds.
   */
  public Optional<String> requestId() {
    return findCause(AwsServiceException.class).map(AwsServiceException::requestId);
  }

  /**
   * How to back off before retrying, or empty when retrying cannot help. Empty whenever an {@link
   * InterruptedException} is among the causes: a retry would fail at once and lose the
   * cancellation.
   */
  public Optional<RetryKind> retryKind() {
    if (findCause(InterruptedException.class).isPresent()) {
      return Optional.empty();
    }
    return Optional.ofNullable(retryKind);
  }

  /**
   * Whether retrying later, at a higher level and with backoff, can help. For an AWS failure, the
   * AWS SDK client has already retried before the failure reaches the caller.
   */
  public boolean retryable() {
    return retryKind().isPresent();
  }

  /**
   * The first exception of {@code type} among this exception's causes and suppressed exceptions.
   * The search is depth first: an exception's own cause chain is searched before the exceptions
   * suppressed alongside it.
   */
  public <T extends Throwable> Optional<T> findCause(Class<T> type) {
    Objects.requireNonNull(type, "type");
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    seen.add(this);
    Deque<Throwable> pending = new ArrayDeque<>();
    if (getCause() != null) {
      pending.add(getCause());
    }
    pending.addAll(Arrays.asList(getSuppressed()));
    while (!pending.isEmpty()) {
      Throwable current = pending.removeFirst();
      if (!seen.add(current)) {
        continue;
      }
      if (type.isInstance(current)) {
        return Optional.of(type.cast(current));
      }
      Throwable[] suppressed = current.getSuppressed();
      for (int i = suppressed.length - 1; i >= 0; i--) {
        pending.addFirst(suppressed[i]);
      }
      if (current.getCause() != null) {
        pending.addFirst(current.getCause());
      }
    }
    return Optional.empty();
  }

  /**
   * Settings every exception accepts. Every setting is optional. Customers use the builders to
   * throw library exceptions from their own components and to create them in tests.
   */
  public abstract static class AbstractBuilder<
      B extends AbstractBuilder<B, E>, E extends MaterialProvidersException> {

    String message;
    Throwable cause;
    Service service;
    Resource resource;
    RetryKind retryKind;

    // Package-private: only this package's exception classes have builders.
    AbstractBuilder(RetryKind defaultRetryKind) {
      this.retryKind = defaultRetryKind;
    }

    /** What went wrong, for people and logs. Not a contract. */
    public B message(String message) {
      this.message = message;
      return self();
    }

    /** The exception behind this one, such as the AWS SDK exception. */
    public B cause(Throwable cause) {
      this.cause = cause;
      return self();
    }

    public B service(Service service) {
      this.service = service;
      return self();
    }

    public B resource(Resource resource) {
      this.resource = resource;
      return self();
    }

    /** Overrides the class's default retry kind; null means not retryable. */
    public B retryKind(RetryKind retryKind) {
      this.retryKind = retryKind;
      return self();
    }

    abstract B self();

    public abstract E build();
  }
}
