// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/**
 * See {@link ErrorKind#NO_MATCHING_DATA_KEY}. Each attempt's failure is kept, in order, in {@link
 * #failures()}. A single attempt is the cause, so the cause chain reaches where it started, such as
 * the AWS SDK exception AWS KMS answered with; several are suppressed exceptions, because none of
 * them alone caused this one. Either way a printed stack trace shows each attempt down to where it
 * started. Search them with {@link #findCause}, for example for an {@link AccessDeniedException}.
 */
public final class NoMatchingDataKeyException extends MaterialProvidersException {

  private static final long serialVersionUID = 1L;

  private final List<Throwable> failures;

  // Set when the builder's retryKind was called, so the attempts' kinds don't override it.
  private final boolean retryKindSet;

  // The cause is skipped by identity: a failure that a caller's component threw may define equals.
  @SuppressWarnings("ReferenceEquality")
  private NoMatchingDataKeyException(Builder builder) {
    super(
        builder.failures.size() == 1 && builder.cause == null
            ? builder.copyWithCause(builder.failures.get(0))
            : builder);
    this.failures = builder.failures;
    this.retryKindSet = builder.retryKindSet;
    // Every failure that is not the cause is suppressed, so the stack trace and findCause reach
    // each one.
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

  /** A builder for a {@link NoMatchingDataKeyException}. */
  public static Builder builder() {
    return new Builder();
  }

  public List<Throwable> failures() {
    return failures;
  }

  /**
   * Its own retry kind, else that of the first of {@link #failures()} that has one, for example a
   * KMS call that was throttled: a retry might reach the key that failed and decrypt with it. A
   * retry kind set on the builder is final, so {@code retryKind(null)} makes it non-retryable even
   * when an attempt is retryable. Empty whenever the thread was interrupted.
   */
  @Override
  public Optional<RetryKind> retryKind() {
    Optional<RetryKind> own = super.retryKind();
    if (own.isPresent() || retryKindSet || findCause(InterruptedException.class).isPresent()) {
      return own;
    }
    for (Throwable failure : failures) {
      // A caller's keyring can let an AWS SDK exception through, unwrapped or inside its own
      // exception.
      Optional<RetryKind> attempt =
          failure instanceof MaterialProvidersException
              ? ((MaterialProvidersException) failure).retryKind()
              : Optional.ofNullable(AwsErrors.retryKindOf(failure, null));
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

    private boolean retryKindSet;

    private Builder() {
      super(null);
    }

    /**
     * Unless {@link #retryKind} set one, the retry kind becomes that of the first AWS SDK exception
     * among {@code cause}, its causes and its suppressed exceptions, by the AWS SDK's default retry
     * rules.
     */
    @Override
    public Builder cause(Throwable cause) {
      super.cause(cause);
      if (!retryKindSet) {
        this.retryKind = AwsErrors.retryKindOf(cause, null);
      }
      return this;
    }

    /** Final, whatever the attempts' kinds are: null makes the exception non-retryable. */
    @Override
    public Builder retryKind(RetryKind retryKind) {
      retryKindSet = true;
      return super.retryKind(retryKind);
    }

    /**
     * Each attempt's failure, in order. A single one becomes the cause unless {@link #cause} sets
     * another; every failure that is not the cause is added as a suppressed exception. Throws
     * {@link NullPointerException} if the list or an element is null.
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

    // A copy with the sole failure as the cause, so that building leaves this builder unchanged.
    private Builder copyWithCause(Throwable soleFailure) {
      Builder copy = new Builder();
      copy.message = message;
      copy.cause = soleFailure;
      copy.service = service;
      copy.resource = resource;
      copy.retryKind = retryKind;
      copy.failures = failures;
      return copy;
    }

    @Override
    public NoMatchingDataKeyException build() {
      return new NoMatchingDataKeyException(this);
    }
  }
}
