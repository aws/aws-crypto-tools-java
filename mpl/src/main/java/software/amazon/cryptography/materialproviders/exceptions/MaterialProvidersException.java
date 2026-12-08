// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.Optional;
import java.util.Set;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/**
 * Root of every exception the library throws on purpose. Unchecked; one subclass per {@link ErrorKind}.
 *
 * <p>The cause is the exception that no encryption library created (an AWS SDK, JCE or caller's exception), or null.
 * A cause passed to a constructor that is itself a {@code MaterialProvidersException}, such as a child keyring's
 * failure, is attached as a suppressed exception instead, and its own cause becomes this exception's cause, so a stack
 * trace stays short and {@link #findCause} reaches the outside exception at once.
 */
public abstract class MaterialProvidersException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final String awsErrorCode;
  private final String requestId;

  // Not protected: the subclasses are exactly the ErrorKind constants, so callers can switch over kind().
  MaterialProvidersException(String message, Throwable cause) {
    this(message, cause, null, null);
  }

  MaterialProvidersException(String message, Throwable cause, Service service, Resource resource) {
    super(message, cause instanceof MaterialProvidersException ? cause.getCause() : cause);
    if (cause instanceof MaterialProvidersException) {
      addSuppressed(cause);
    }
    this.service = service;
    this.resource = resource;
    Throwable outside = getCause();
    AwsServiceException aws = outside instanceof AwsServiceException ? (AwsServiceException) outside : null;
    this.awsErrorCode = aws == null || aws.awsErrorDetails() == null ? null : aws.awsErrorDetails().errorCode();
    this.requestId = aws == null ? null : aws.requestId();
  }

  public abstract ErrorKind kind();

  /**
   * The AWS service that failed or answered with the failure. Null when the failure did not come from an AWS call,
   * and when the exception was built without one, which the two-argument constructors do.
   */
  public Service service() {
    return service;
  }

  /**
   * What the failure is about, such as the KMS key or the key store table; null when the place that threw
   * does not know one. Test it with {@code instanceof}; see {@link Resource} for the types.
   */
  public Resource resource() {
    return resource;
  }

  /**
   * The error code AWS returned, such as {@code AccessDeniedException}, when the cause is the AWS SDK exception
   * for that answer; null otherwise, including when the service answered but the answer was invalid.
   */
  public String awsErrorCode() {
    return awsErrorCode;
  }

  /** The AWS request ID of the failed call, when the cause is the AWS SDK exception for it; null otherwise. */
  public String requestId() {
    return requestId;
  }

  /**
   * Whether repeating the same call might succeed. With an AWS SDK exception among the causes, as the AWS SDK for
   * Java v2's default retry strategy decides for it: throttling, a 5xx answer, or a call that got no answer, but not
   * a call whose whole time ran out. Without one, true for {@link ErrorKind#THROTTLING} and
   * {@link ErrorKind#NO_RESPONSE}. False whenever the thread was interrupted (an {@link InterruptedException} cause):
   * a retry would fail at once and lose the cancellation.
   */
  public boolean isRetryable() {
    if (findCause(InterruptedException.class).isPresent()) {
      return false;
    }
    if (kind() == ErrorKind.THROTTLING) {
      return true;
    }
    Optional<SdkException> sdk = findCause(SdkException.class);
    if (sdk.isPresent()) {
      return AwsErrors.isRetryable(sdk.get());
    }
    return kind() == ErrorKind.NO_RESPONSE;
  }

  /** The first exception of {@code type} among this exception's causes and suppressed exceptions, searched depth first. */
  public <T extends Throwable> Optional<T> findCause(Class<T> type) {
    return find(getCause(), type, Collections.newSetFromMap(new IdentityHashMap<>()));
  }

  private <T extends Throwable> Optional<T> find(Throwable start, Class<T> type, Set<Throwable> seen) {
    Deque<Throwable> pending = new ArrayDeque<>();
    for (Throwable suppressed : getSuppressed()) {
      pending.add(suppressed);
    }
    if (start != null) {
      pending.addFirst(start);
    }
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
}
