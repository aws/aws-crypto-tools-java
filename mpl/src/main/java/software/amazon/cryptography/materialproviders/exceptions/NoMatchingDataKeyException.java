// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/**
 * See {@link ErrorKind#NO_MATCHING_DATA_KEY}.
 * Each attempt's failure is kept, in order, in {@link #failures()}. A single attempt is the cause, so the cause chain
 * reaches where it started, such as the AWS SDK exception AWS KMS answered with; several are suppressed exceptions,
 * because none of them alone caused this one. Either way a printed stack trace shows each attempt down to where it
 * started. Search them with {@link #findCause}, for example for an {@link AccessDeniedException}.
 */
public final class NoMatchingDataKeyException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private final List<Throwable> failures;

  private NoMatchingDataKeyException(Builder builder) {
    super(builder.withSoleFailureAsCause());
    this.failures = builder.failures;
    // Every failure that is not the cause is suppressed, so the stack trace and findCause reach each one.
    for (Throwable failure : failures) {
      if (failure != getCause()) {
        addSuppressed(failure);
      }
    }
  }

  /** With no failures: no data key was for this keyring, so nothing was tried. */
  public NoMatchingDataKeyException(String message) {
    this(builder().message(message));
  }

  public NoMatchingDataKeyException(String message, List<? extends Throwable> failures) {
    this(builder().message(message).failures(failures));
  }

  public static Builder builder() {
    return new Builder();
  }

  public List<Throwable> failures() {
    return failures;
  }

  /**
   * Its own retry kind, else the first of {@link #failures()} that has one, for example a KMS call that was
   * throttled: a retry might reach the key that failed and decrypt with it. Empty whenever the thread was
   * interrupted.
   */
  @Override
  public Optional<RetryKind> retryKind() {
    Optional<RetryKind> own = super.retryKind();
    if (own.isPresent() || findCause(InterruptedException.class).isPresent()) {
      return own;
    }
    for (Throwable failure : failures) {
      // A caller's keyring can let an AWS SDK exception through unwrapped.
      Optional<RetryKind> attempt = failure instanceof MaterialProvidersException
        ? ((MaterialProvidersException) failure).retryKind()
        : failure instanceof SdkException ? Optional.ofNullable(AwsErrors.retryKind((SdkException) failure)) : Optional.empty();
      if (attempt.isPresent()) {
        return attempt;
      }
    }
    return Optional.empty();
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.NO_MATCHING_DATA_KEY;
  }

  /** Builds a {@link NoMatchingDataKeyException}. */
  public static final class Builder extends AbstractBuilder<Builder, NoMatchingDataKeyException> {

    private List<Throwable> failures = Collections.emptyList();

    private Builder() {
      super(null);
    }

    /**
     * Each attempt's failure, in order. A single one becomes the cause unless {@link #cause} sets another; every
     * failure that is not the cause is added as a suppressed exception. Throws {@link NullPointerException} if the list or an element is null.
     */
    public Builder failures(List<? extends Throwable> failures) {
      List<Throwable> copy = new ArrayList<Throwable>(failures);
      for (Throwable failure : copy) {
        Objects.requireNonNull(failure, "failures");
      }
      this.failures = Collections.unmodifiableList(copy);
      return this;
    }

    @Override
    Builder self() {
      return this;
    }

    // Runs before the base constructor reads the cause.
    private Builder withSoleFailureAsCause() {
      if (failures.size() == 1 && cause == null) {
        cause = failures.get(0);
      }
      return this;
    }

    @Override
    public NoMatchingDataKeyException build() {
      return new NoMatchingDataKeyException(this);
    }
  }
}
