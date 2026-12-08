// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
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
import software.amazon.cryptography.materialproviders.exceptions.NoResponseException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.exceptions.ServiceException;
import software.amazon.cryptography.materialproviders.exceptions.ThrottlingException;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

/**
 * Classifies a failed KMS or DynamoDB call by the service's error code, with the SDK exception as the cause.
 * The throttling codes follow the AWS SDK's throttling classifier; the other lists group service error codes by meaning.
 *
 * <p>The SDK message is kept: the Dafny-based MPL surfaced the SDK exception itself,
 * and rebuilt a modeled KMS error from its message.
 */
public final class AwsErrors {

  // The SDK's own classifier knows the other throttling codes and HTTP 429.
  // DynamoDB returns LimitExceededException for too many concurrent control plane requests such as CreateTable.
  private static final Set<String> THROTTLING_CODES = codes("LimitExceededException");
  private static final Set<String> ACCESS_DENIED_CODES = codes(
    "AccessDeniedException",
    "NotAuthorized",
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "IncompleteSignature",
    "IncompleteSignatureException",
    "MissingAuthenticationTokenException",
    "ExpiredTokenException",
    "InvalidGrantTokenException"
  );
  // KMS reports NotFoundException, DynamoDB ResourceNotFoundException.
  private static final Set<String> NOT_FOUND_CODES = codes("NotFoundException", "ResourceNotFoundException");
  private static final Set<String> CONFLICT_CODES = codes("ConditionalCheckFailedException", "TransactionConflictException");
  // TransactionCanceledException reason codes for a write that lost to another write.
  private static final Set<String> CONFLICT_REASONS = codes("ConditionalCheckFailed", "TransactionConflict");
  // TransactionCanceledException reason codes for an item that ran out of capacity.
  // DynamoDB sends them with HTTP 400, so the SDK does not see a throttling error.
  // A reason for a lost write takes precedence, since the caller has to read the item again before retrying.
  private static final Set<String> THROTTLING_REASONS = codes("ThrottlingError", "ProvisionedThroughputExceeded");

  // The HTTP status codes the AWS SDK's default retry strategy retries (sdk-core SdkDefaultRetrySetting), and the
  // error codes an AWS client's default strategy adds (aws-core AwsRetryStrategy, AwsErrorCode.RETRYABLE_ERROR_CODES).
  private static final Set<Integer> RETRYABLE_STATUS_CODES = new HashSet<>(Arrays.asList(500, 502, 503, 504));
  private static final Set<String> RETRYABLE_ERROR_CODES =
    codes("PriorRequestNotComplete", "RequestTimeout", "RequestTimeoutException", "InternalError");

  private AwsErrors() {}

  /**
   * Whether an AWS client's default retry strategy in the AWS SDK for Java v2 would retry {@code e}: a throttling or
   * clock-skew answer; an answer the SDK models as retryable, with a retryable error code such as
   * {@code RequestTimeout}, or with status 500, 502, 503 or 504; or a failure that is a
   * {@link RetryableException}, an {@link IOException} or an {@link ApiCallAttemptTimeoutException}, or has one as
   * its direct cause. An {@link ApiCallTimeoutException}, the call's whole time running out, is not retried. Mirrors
   * sdk-core's {@code SdkDefaultRetryStrategy.configure} and aws-core's {@code AwsRetryStrategy.configure} (2.31.48).
   */
  public static boolean isRetryable(SdkException e) {
    if (RetryUtils.isThrottlingException(e) || RetryUtils.isClockSkewException(e) || RetryUtils.isRetryableException(e)) {
      return true;
    }
    if (e instanceof SdkServiceException && RETRYABLE_STATUS_CODES.contains(((SdkServiceException) e).statusCode())) {
      return true;
    }
    if (e instanceof AwsServiceException) {
      AwsErrorDetails details = ((AwsServiceException) e).awsErrorDetails();
      if (details != null && RETRYABLE_ERROR_CODES.contains(details.errorCode())) {
        return true;
      }
    }
    // Like the SDK's retryOnExceptionOrCauseInstanceOf, the exception and its direct cause only. The SDK also lists
    // UncheckedIOException, which is always caused by an IOException.
    return isRetryableType(e) || isRetryableType(e.getCause());
  }

  private static boolean isRetryableType(Throwable t) {
    return (
      t instanceof RetryableException ||
      t instanceof IOException ||
      t instanceof java.io.UncheckedIOException ||
      t instanceof ApiCallAttemptTimeoutException
    );
  }

  private static boolean isTransportFailure(SdkException e) {
    // Whatever the SDK would retry is a transport failure, so a client-side failure that is retryable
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

  /** The exception for a failed call to {@code service} about {@code resource}. */
  public static MaterialProvidersException from(SdkException e, Service service, Resource resource) {
    String message = e.getMessage();
    if (!(e instanceof AwsServiceException)) {
      // Only a transport failure is worth retrying; a client-side failure such as missing credentials is configuration.
      return isTransportFailure(e) ? new NoResponseException(message, e, service, resource) : new ValidationException(message, e, service, resource);
    }
    AwsServiceException answer = (AwsServiceException) e;
    String code = answer.awsErrorDetails() == null ? null : answer.awsErrorDetails().errorCode();
    if (THROTTLING_CODES.contains(code) || answer.isThrottlingException()) {
      return new ThrottlingException(message, e, service, resource);
    }
    if (ACCESS_DENIED_CODES.contains(code)) {
      return new AccessDeniedException(message, e, service, resource);
    }
    if (NOT_FOUND_CODES.contains(code)) {
      return new ResourceNotFoundException(message, e, service, resource);
    }
    if (CONFLICT_CODES.contains(code) || hasCancellationReason(e, CONFLICT_REASONS)) {
      return new ConflictException(message, e, service, resource);
    }
    if (hasCancellationReason(e, THROTTLING_REASONS)) {
      return new ThrottlingException(message, e, service, resource);
    }
    return new ServiceException(message, e, service, resource);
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

  private static Set<String> codes(String... codes) {
    return new HashSet<>(Arrays.asList(codes));
  }
}
