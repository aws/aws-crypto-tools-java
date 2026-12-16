// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Set;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.core.exception.RetryableException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.awssdk.core.retry.RetryUtils;
import software.amazon.awssdk.services.dynamodb.model.CancellationReason;
import software.amazon.awssdk.services.dynamodb.model.TransactionCanceledException;
import software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException;
import software.amazon.cryptography.materialproviders.exceptions.ConflictException;
import software.amazon.cryptography.materialproviders.exceptions.DispatchException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.materialproviders.exceptions.RetryKind;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.exceptions.ServiceException;
import software.amazon.cryptography.materialproviders.exceptions.ThrottlingException;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

/**
 * Classifies a failed KMS or DynamoDB call by the service's error code, with the SDK exception as
 * the cause. The throttling codes follow the AWS SDK's throttling classifier; the other lists group
 * service error codes by meaning.
 *
 * <p>The message starts from the service's own text. The Dafny-based MPL copied the SDK's whole
 * {@code getMessage()}, which adds "(Service: ..., Status Code: ..., Request ID: ...)"; here the
 * library exception's suffix names the service and the request ID instead, so they don't appear
 * twice. The SDK exception stays the cause, with its full message.
 */
public final class AwsErrors {

  // The SDK's own classifier knows the other throttling codes and HTTP 429.
  // DynamoDB returns LimitExceededException for too many concurrent control plane requests such as
  // CreateTable.
  private static final Set<String> THROTTLING_CODES = codes("LimitExceededException");
  private static final Set<String> ACCESS_DENIED_CODES =
      codes(
          "AccessDeniedException",
          "NotAuthorized",
          "UnrecognizedClientException",
          "InvalidSignatureException",
          "IncompleteSignature",
          "IncompleteSignatureException",
          "MissingAuthenticationTokenException",
          "ExpiredTokenException",
          "InvalidGrantTokenException");
  // KMS reports NotFoundException, DynamoDB ResourceNotFoundException.
  private static final Set<String> NOT_FOUND_CODES =
      codes("NotFoundException", "ResourceNotFoundException");
  private static final Set<String> CONFLICT_CODES =
      codes("ConditionalCheckFailedException", "TransactionConflictException");
  // TransactionCanceledException reason codes for a write that lost to another write.
  private static final Set<String> CONFLICT_REASONS =
      codes("ConditionalCheckFailed", "TransactionConflict");
  // TransactionCanceledException reason codes for an item that ran out of capacity.
  // DynamoDB sends them with HTTP 400, so the SDK does not see a throttling error.
  // A reason for a lost write takes precedence, since the caller has to read the item again before
  // retrying.
  private static final Set<String> THROTTLING_REASONS =
      codes("ThrottlingError", "ProvisionedThroughputExceeded");

  // The HTTP status codes the AWS SDK's default retry strategy retries (sdk-core
  // SdkDefaultRetrySetting), and the
  // error codes an AWS client's default strategy adds (aws-core AwsRetryStrategy,
  // AwsErrorCode.RETRYABLE_ERROR_CODES).
  private static final Set<Integer> RETRYABLE_STATUS_CODES =
      new HashSet<>(Arrays.asList(500, 502, 503, 504));
  private static final Set<String> RETRYABLE_ERROR_CODES =
      codes(
          "PriorRequestNotComplete", "RequestTimeout", "RequestTimeoutException", "InternalError");

  private AwsErrors() {}

  /**
   * Whether an AWS client's default retry strategy in the AWS SDK for Java v2 would retry {@code
   * e}: a throttling or clock-skew answer; an answer the SDK models as retryable, with a retryable
   * error code such as {@code RequestTimeout}, or with status 500, 502, 503 or 504; or a failure
   * that is a {@link RetryableException}, an {@link IOException} or an {@link
   * ApiCallAttemptTimeoutException}, or has one as its direct cause. An {@link
   * ApiCallTimeoutException}, the call's whole time running out, is not retried. Mirrors sdk-core's
   * {@code SdkDefaultRetryStrategy.configure} and aws-core's {@code AwsRetryStrategy.configure}
   * (2.31.48).
   */
  public static boolean isRetryable(SdkException e) {
    if (RetryUtils.isThrottlingException(e)
        || RetryUtils.isClockSkewException(e)
        || RetryUtils.isRetryableException(e)) {
      return true;
    }
    if (e instanceof SdkServiceException
        && RETRYABLE_STATUS_CODES.contains(((SdkServiceException) e).statusCode())) {
      return true;
    }
    if (e instanceof AwsServiceException) {
      AwsErrorDetails details = ((AwsServiceException) e).awsErrorDetails();
      if (details != null && RETRYABLE_ERROR_CODES.contains(details.errorCode())) {
        return true;
      }
    }
    // Like the SDK's retryOnExceptionOrCauseInstanceOf, the exception and its direct cause only.
    return isRetryableType(e) || isRetryableType(e.getCause());
  }

  private static boolean isRetryableType(Throwable t) {
    return (t instanceof RetryableException
        || t instanceof IOException
        || t instanceof java.io.UncheckedIOException
        || t instanceof ApiCallAttemptTimeoutException);
  }

  private static boolean isTransportFailure(SdkException e) {
    // Whatever the SDK would retry is a transport failure, so a client-side failure that is
    // retryable
    // is never classified as configuration.
    if (e.retryable() || isRetryable(e) || e instanceof ApiCallTimeoutException) {
      return true;
    }
    for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
      if (cause instanceof IOException) {
        return true;
      }
    }
    return false;
  }

  /**
   * How to back off before retrying {@code e}, or null when {@link #isRetryable} says retrying
   * cannot help: {@link RetryKind#THROTTLING} for a throttling answer, {@link RetryKind#SERVER} for
   * any other answer, and {@link RetryKind#TRANSIENT} for a call that got no answer.
   */
  public static RetryKind retryKind(SdkException e) {
    if (!isRetryable(e)) {
      return null;
    }
    if (RetryUtils.isThrottlingException(e)) {
      return RetryKind.THROTTLING;
    }
    return e instanceof SdkServiceException ? RetryKind.SERVER : RetryKind.TRANSIENT;
  }

  /**
   * The retry kind of an exception that wraps {@code cause}: {@link #retryKind(SdkException)} of
   * the first AWS SDK exception in {@code cause}, its causes and its suppressed exceptions,
   * searched depth first as {@link MaterialProvidersException#findCause} searches, or {@code
   * fallback} when there is none.
   */
  public static RetryKind retryKindOf(Throwable cause, RetryKind fallback) {
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>());
    Deque<Throwable> pending = new ArrayDeque<>();
    if (cause != null) {
      pending.add(cause);
    }
    while (!pending.isEmpty()) {
      Throwable current = pending.removeFirst();
      if (!seen.add(current)) {
        continue;
      }
      if (current instanceof SdkException) {
        return retryKind((SdkException) current);
      }
      Throwable[] suppressed = current.getSuppressed();
      for (int i = suppressed.length - 1; i >= 0; i--) {
        pending.addFirst(suppressed[i]);
      }
      if (current.getCause() != null) {
        pending.addFirst(current.getCause());
      }
    }
    return fallback;
  }

  /** The exception for a failed call to {@code service} about {@code resource}. */
  public static MaterialProvidersException from(
      SdkException e, Service service, Resource resource) {
    RetryKind retryKind = retryKind(e);
    if (!(e instanceof AwsServiceException)) {
      // Only a transport failure is worth retrying; a client-side failure such as missing
      // credentials is configuration.
      MaterialProvidersException.AbstractBuilder<?, ?> builder =
          isTransportFailure(e) ? DispatchException.builder() : ValidationException.builder();
      return builder
          .message(e.getMessage())
          .cause(e)
          .service(service)
          .resource(resource)
          .retryKind(retryKind)
          .build();
    }
    AwsServiceException answer = (AwsServiceException) e;
    AwsErrorDetails details = answer.awsErrorDetails();
    String code = details == null ? null : details.errorCode();
    // Use the service's own text. When the service sent none, or only whitespace, use the SDK's raw
    // message; for a
    // JSON error that is "Service returned error code <code>" or "Service returned HTTP status code
    // <status>".
    String message =
        details != null && !isBlank(details.errorMessage())
            ? details.errorMessage()
            : answer.rawMessage();
    MaterialProvidersException.AbstractBuilder<?, ?> builder;
    if (THROTTLING_CODES.contains(code) || answer.isThrottlingException()) {
      builder = ThrottlingException.builder();
    } else if (ACCESS_DENIED_CODES.contains(code)) {
      builder = AccessDeniedException.builder();
    } else if (NOT_FOUND_CODES.contains(code)) {
      builder = ResourceNotFoundException.builder();
    } else if (CONFLICT_CODES.contains(code) || hasCancellationReason(e, CONFLICT_REASONS)) {
      builder = ConflictException.builder();
    } else if (hasCancellationReason(e, THROTTLING_REASONS)) {
      builder = ThrottlingException.builder();
    } else {
      builder = ServiceException.builder();
    }
    builder.message(message).cause(e).service(service).resource(resource);
    // A throttling exception keeps its class's retry kind even when the SDK would not retry the
    // answer,
    // such as a TransactionCanceledException for an item out of capacity.
    if (!(builder instanceof ThrottlingException.Builder)) {
      builder.retryKind(retryKind);
    }
    return builder.build();
  }

  private static boolean hasCancellationReason(SdkException e, Set<String> reasons) {
    if (!(e instanceof TransactionCanceledException)) {
      return false;
    }
    for (CancellationReason reason : ((TransactionCanceledException) e).cancellationReasons()) {
      if (reasons.contains(reason.code())) {
        return true;
      }
    }
    return false;
  }

  // Blank as the SDK's StringUtils.isBlank defines it, which the SDK uses to choose between the two
  // messages.
  private static boolean isBlank(String text) {
    if (text == null) {
      return true;
    }
    for (int i = 0; i < text.length(); i++) {
      if (!Character.isWhitespace(text.charAt(i))) {
        return false;
      }
    }
    return true;
  }

  private static Set<String> codes(String... codes) {
    return new HashSet<>(Arrays.asList(codes));
  }
}
