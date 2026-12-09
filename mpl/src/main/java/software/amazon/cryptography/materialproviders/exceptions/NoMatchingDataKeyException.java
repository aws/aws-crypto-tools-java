// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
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

  public NoMatchingDataKeyException(String message, List<? extends Throwable> failures) {
    super(message, failures.size() == 1 ? Objects.requireNonNull(failures.get(0), "failures") : null);
    this.failures = Collections.unmodifiableList(new ArrayList<Throwable>(failures));
    if (failures.size() > 1) {
      for (Throwable failure : failures) {
        addSuppressed(failure);
      }
    }
  }

  public List<Throwable> failures() {
    return failures;
  }

  /**
   * Also true when any of {@link #failures()} is retryable, for example a KMS call that was throttled:
   * a retry might reach the key that failed and decrypt with it.
   * False whenever the thread was interrupted.
   */
  @Override
  public boolean isRetryable() {
    if (super.isRetryable()) {
      return true;
    }
    if (findCause(InterruptedException.class).isPresent()) {
      return false;
    }
    for (Throwable failure : failures) {
      // A caller's keyring can let an AWS SDK exception through unwrapped.
      if (failure instanceof MaterialProvidersException ? ((MaterialProvidersException) failure).isRetryable() : isRetryableSdk(failure)) {
        return true;
      }
    }
    return false;
  }

  private static boolean isRetryableSdk(Throwable failure) {
    return failure instanceof SdkException && AwsErrors.isRetryable((SdkException) failure);
  }

  @Override
  public ErrorKind kind() {
    return ErrorKind.NO_MATCHING_DATA_KEY;
  }
}
