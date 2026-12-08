// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.services.dynamodb.model.CancellationReason;
import software.amazon.awssdk.services.dynamodb.model.DynamoDbException;
import software.amazon.awssdk.services.dynamodb.model.TransactionCanceledException;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.cryptography.materialproviders.exceptions.ErrorKind;
import software.amazon.cryptography.materialproviders.exceptions.KeyStoreTableResource;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

// The error code of every failed AWS call picks the kind; the SDK exception stays the cause.
class AwsErrorsTest {

  private static final Resource RESOURCE = KeyStoreTableResource.of("table");

  // Every kind carries the service and resource it was given, and the error code of an SDK service exception.
  private static MaterialProvidersException from(SdkException e) {
    MaterialProvidersException mapped = AwsErrors.from(e, Service.DYNAMODB, RESOURCE);
    assertEquals(Service.DYNAMODB, mapped.service(), e.getMessage());
    assertSame(RESOURCE, mapped.resource(), e.getMessage());
    AwsErrorDetails details = e instanceof AwsServiceException ? ((AwsServiceException) e).awsErrorDetails() : null;
    assertEquals(details == null ? null : details.errorCode(), mapped.awsErrorCode(), e.getMessage());
    return mapped;
  }

  @Test
  void errorCodes() {
    Map<String, ErrorKind> expected = new LinkedHashMap<>();
    for (String code : Arrays.asList(
      "Throttling", "ThrottlingException", "ThrottledException", "RequestThrottledException", "TooManyRequestsException",
      "ProvisionedThroughputExceededException", "TransactionInProgressException", "RequestLimitExceeded",
      "BandwidthLimitExceeded", "LimitExceededException", "RequestThrottled", "SlowDown"
    )) {
      expected.put(code, ErrorKind.THROTTLING);
    }
    for (String code : Arrays.asList(
      "AccessDeniedException", "NotAuthorized", "UnrecognizedClientException", "InvalidSignatureException",
      "IncompleteSignature", "IncompleteSignatureException", "MissingAuthenticationTokenException",
      "ExpiredTokenException", "InvalidGrantTokenException"
    )) {
      expected.put(code, ErrorKind.ACCESS_DENIED);
    }
    expected.put("NotFoundException", ErrorKind.RESOURCE_NOT_FOUND);
    expected.put("ResourceNotFoundException", ErrorKind.RESOURCE_NOT_FOUND);
    expected.put("ConditionalCheckFailedException", ErrorKind.CONFLICT);
    expected.put("TransactionConflictException", ErrorKind.CONFLICT);
    expected.put("InvalidCiphertextException", ErrorKind.SERVICE);
    expected.put("KMSInternalException", ErrorKind.SERVICE);
    expected.put("ValidationException", ErrorKind.SERVICE);
    for (Map.Entry<String, ErrorKind> entry : expected.entrySet()) {
      for (AwsServiceException e : Arrays.asList(kms(entry.getKey(), 400), ddb(entry.getKey(), 400))) {
        MaterialProvidersException mapped = from(e);
        assertEquals(entry.getValue(), mapped.kind(), entry.getKey());
        assertSame(e, mapped.getCause());
        assertEquals(e.getMessage(), mapped.getMessage());
      }
    }
  }

  @Test
  void throttlingByStatusAndUnknownCodes() {
    assertEquals(ErrorKind.THROTTLING, from(kms("SomethingNew", 429)).kind());
    assertEquals(ErrorKind.SERVICE, from(kms("SomethingNew", 400)).kind());
    assertEquals(ErrorKind.SERVICE, from(KmsException.builder().message("no details").build()).kind());
  }

  @Test
  void transactionCancellationReasons() {
    assertEquals(ErrorKind.CONFLICT, from(cancelled("None", "ConditionalCheckFailed")).kind());
    assertEquals(ErrorKind.CONFLICT, from(cancelled("TransactionConflict", "None")).kind());
    assertEquals(ErrorKind.SERVICE, from(cancelled("None", "ValidationError")).kind());
    assertEquals(ErrorKind.SERVICE, from(cancelled()).kind());
    assertEquals(ErrorKind.THROTTLING, from(cancelled("None", "ThrottlingError")).kind());
    assertEquals(ErrorKind.THROTTLING, from(cancelled("ProvisionedThroughputExceeded", "None")).kind());
    assertEquals(ErrorKind.CONFLICT, from(cancelled("ThrottlingError", "ConditionalCheckFailed")).kind());
  }

  // Network and timeout failures are dispatch failures. As in the AWS SDK's default retry strategy, a network
  // failure or an attempt that timed out is retryable; a call whose whole time ran out is not.
  @Test
  void requestsThatFailedToSend() {
    for (SdkException e : java.util.Arrays.<SdkException>asList(
      SdkClientException.create("Unable to execute HTTP request", new java.net.SocketTimeoutException("read timed out")),
      software.amazon.awssdk.core.exception.ApiCallTimeoutException.create(1000),
      software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException.create(1000)
    )) {
      MaterialProvidersException mapped = from(e);
      assertEquals(ErrorKind.NO_RESPONSE, mapped.kind(), e.getMessage());
      assertEquals(!(e instanceof software.amazon.awssdk.core.exception.ApiCallTimeoutException), mapped.isRetryable(), e.getMessage());
      assertSame(e, mapped.getCause());
    }
  }

  // The AWS SDK's default retry rules for an answer: 500, 502, 503 and 504, a modeled retryable code, throttling and
  // clock skew are retryable; any other client error is not.
  @Test
  void answersFollowTheSdksDefaultRetryRules() {
    for (int status : new int[] { 500, 502, 503, 504 }) {
      assertTrue(AwsErrors.isRetryable(kms("KMSInternalException", status)), String.valueOf(status));
      assertTrue(from(kms("KMSInternalException", status)).isRetryable(), String.valueOf(status));
    }
    assertFalse(AwsErrors.isRetryable(kms("KMSInternalException", 501)));
    for (String code : new String[] { "PriorRequestNotComplete", "RequestTimeout", "RequestTimeoutException", "InternalError" }) {
      assertTrue(AwsErrors.isRetryable(kms(code, 400)), code);
    }
    assertTrue(AwsErrors.isRetryable(kms("RequestTimeTooSkewed", 400)));
    assertTrue(AwsErrors.isRetryable(kms("ThrottlingException", 400)));
    assertFalse(AwsErrors.isRetryable(kms("AccessDeniedException", 400)));
    assertFalse(from(kms("AccessDeniedException", 400)).isRetryable());
    assertFalse(AwsErrors.isRetryable(SdkClientException.create("Unable to load credentials")));
    assertTrue(AwsErrors.isRetryable(SdkClientException.create("wrapped", new java.io.UncheckedIOException(new java.io.IOException("reset")))));
    assertTrue(AwsErrors.isRetryable(software.amazon.awssdk.core.exception.RetryableException.create("retry")));
  }

  // A client-side failure the SDK would retry, such as one caused by a RetryableException or an attempt timeout, is a
  // dispatch failure, never a retryable configuration failure.
  @Test
  void aRetryableClientFailureIsNoResponse() {
    for (SdkException e : java.util.Arrays.<SdkException>asList(
      SdkClientException.create("x", software.amazon.awssdk.core.exception.RetryableException.create("y")),
      SdkClientException.create("x", software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException.create(1000))
    )) {
      MaterialProvidersException mapped = from(e);
      assertEquals(ErrorKind.NO_RESPONSE, mapped.kind(), e.getCause().toString());
      assertTrue(mapped.isRetryable(), e.getCause().toString());
    }
  }

  // A client-side failure without a transport cause, such as missing credentials, is configuration and not retryable.
  @Test
  void clientFailuresWithoutATransportCause() {
    SdkException e = SdkClientException.create("Unable to load credentials from any of the providers in the chain");
    MaterialProvidersException mapped = from(e);
    assertEquals(ErrorKind.VALIDATION, mapped.kind());
    assertFalse(mapped.isRetryable());
    assertSame(e, mapped.getCause());
  }

  private static AwsServiceException kms(String code, int status) {
    return KmsException.builder()
      .message(code + " message")
      .statusCode(status)
      .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage(code + " message").build())
      .build();
  }

  private static AwsServiceException ddb(String code, int status) {
    return DynamoDbException.builder()
      .message(code + " message")
      .statusCode(status)
      .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage(code + " message").build())
      .build();
  }

  private static TransactionCanceledException cancelled(String... codes) {
    CancellationReason[] reasons = new CancellationReason[codes.length];
    for (int i = 0; i < codes.length; i++) {
      reasons[i] = CancellationReason.builder().code(codes[i]).build();
    }
    return TransactionCanceledException.builder()
      .message("Transaction cancelled")
      .statusCode(400)
      .awsErrorDetails(AwsErrorDetails.builder().errorCode("TransactionCanceledException").build())
      .cancellationReasons(reasons)
      .build();
  }
}
