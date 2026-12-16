// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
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
import software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.RetryKind;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.exceptions.ServiceException;
import software.amazon.cryptography.materialproviders.exceptions.ThrottlingException;

// The error code of every failed AWS call picks the kind; the SDK exception stays the cause.
class AwsErrorsTest {

  private static final Resource RESOURCE = KeyStoreTableResource.of("table");
  private static final Resource KEY = KmsKeyResource.of("key-1");

  // Every kind carries the service and resource it was given, and the error code of an SDK service
  // exception.
  private static MaterialProvidersException from(SdkException e) {
    MaterialProvidersException mapped = AwsErrors.from(e, Service.DYNAMODB, RESOURCE);
    assertEquals(Optional.of(Service.DYNAMODB), mapped.service(), e.getMessage());
    assertSame(RESOURCE, mapped.resource().get(), e.getMessage());
    AwsErrorDetails details =
        e instanceof AwsServiceException ? ((AwsServiceException) e).awsErrorDetails() : null;
    assertEquals(
        Optional.ofNullable(details == null ? null : details.errorCode()),
        mapped.errorCode(),
        e.getMessage());
    return mapped;
  }

  @Test
  void errorCodes() {
    Map<String, ErrorKind> expected = new LinkedHashMap<>();
    for (String code :
        Arrays.asList(
            "Throttling",
            "ThrottlingException",
            "ThrottledException",
            "RequestThrottledException",
            "TooManyRequestsException",
            "ProvisionedThroughputExceededException",
            "TransactionInProgressException",
            "RequestLimitExceeded",
            "BandwidthLimitExceeded",
            "LimitExceededException",
            "RequestThrottled",
            "SlowDown")) {
      expected.put(code, ErrorKind.THROTTLING);
    }
    for (String code :
        Arrays.asList(
            "AccessDeniedException",
            "NotAuthorized",
            "UnrecognizedClientException",
            "InvalidSignatureException",
            "IncompleteSignature",
            "IncompleteSignatureException",
            "MissingAuthenticationTokenException",
            "ExpiredTokenException",
            "InvalidGrantTokenException")) {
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
      for (AwsServiceException e :
          Arrays.asList(kms(entry.getKey(), 400), ddb(entry.getKey(), 400))) {
        MaterialProvidersException mapped = from(e);
        assertEquals(entry.getValue(), mapped.kind(), entry.getKey());
        assertSame(e, mapped.getCause());
        assertEquals(
            entry.getKey()
                + " message (Amazon DynamoDB, DynamoDB table table, "
                + entry.getKey()
                + ")",
            mapped.getMessage());
      }
    }
  }

  // The SDK's getMessage() adds "(Service: ..., Status Code: ..., Request ID: ...)"; the library's
  // suffix already names
  // the service and request ID, so the message starts from the service's own text, which wins over
  // the raw message.
  @Test
  void theMessageIsTheServicesTextWithoutTheSdksDiagnostics() {
    AwsServiceException e =
        KmsException.builder()
            .message("raw text")
            .statusCode(400)
            .requestId("req-1")
            .awsErrorDetails(
                AwsErrorDetails.builder()
                    .errorCode("AccessDeniedException")
                    .errorMessage("Access denied")
                    .serviceName("Kms")
                    .build())
            .build();
    assertEquals(
        "Access denied (AWS KMS, KMS key key-1, AccessDeniedException, Request ID: req-1)",
        AwsErrors.from(e, Service.KMS, KEY).getMessage());
  }

  @Test
  void withoutTheServicesTextTheMessageIsTheSdksRawMessage() {
    AwsServiceException e =
        KmsException.builder()
            .message("raw text")
            .statusCode(400)
            .requestId("req-1")
            .awsErrorDetails(
                AwsErrorDetails.builder()
                    .errorCode("AccessDeniedException")
                    .serviceName("Kms")
                    .build())
            .build();
    assertEquals(
        "raw text (AWS KMS, KMS key key-1, AccessDeniedException, Request ID: req-1)",
        AwsErrors.from(e, Service.KMS, KEY).getMessage());
  }

  @Test
  void aBlankServiceTextIsReplacedByTheSdksRawMessage() {
    AwsServiceException e =
        KmsException.builder()
            .message("Service returned error code AccessDeniedException")
            .statusCode(400)
            .awsErrorDetails(
                AwsErrorDetails.builder()
                    .errorCode("AccessDeniedException")
                    .errorMessage(" \u3000")
                    .serviceName("Kms")
                    .build())
            .build();
    assertEquals(
        "Service returned error code AccessDeniedException (AWS KMS, KMS key key-1, AccessDeniedException)",
        AwsErrors.from(e, Service.KMS, KEY).getMessage());
  }

  @Test
  void withoutErrorDetailsTheMessageIsTheSdksRawMessage() {
    assertEquals(
        "no details (AWS KMS, KMS key key-1)",
        AwsErrors.from(
                KmsException.builder().message("no details").numAttempts(2).build(),
                Service.KMS,
                KEY)
            .getMessage());
  }

  @Test
  void withoutAnyTextTheMessageIsTheSuffixAlone() {
    AwsServiceException e =
        KmsException.builder()
            .statusCode(400)
            .requestId("req-1")
            .awsErrorDetails(
                AwsErrorDetails.builder()
                    .errorCode("AccessDeniedException")
                    .serviceName("Kms")
                    .build())
            .build();
    assertEquals(
        "(AWS KMS, KMS key key-1, AccessDeniedException, Request ID: req-1)",
        AwsErrors.from(e, Service.KMS, KEY).getMessage());
  }

  @Test
  void throttlingByStatusAndUnknownCodes() {
    assertEquals(ErrorKind.THROTTLING, from(kms("SomethingNew", 429)).kind());
    assertEquals(ErrorKind.SERVICE, from(kms("SomethingNew", 400)).kind());
    assertEquals(
        ErrorKind.SERVICE, from(KmsException.builder().message("no details").build()).kind());
  }

  @Test
  void transactionCancellationReasons() {
    assertEquals(ErrorKind.CONFLICT, from(cancelled("None", "ConditionalCheckFailed")).kind());
    assertEquals(ErrorKind.CONFLICT, from(cancelled("TransactionConflict", "None")).kind());
    assertEquals(ErrorKind.SERVICE, from(cancelled("None", "ValidationError")).kind());
    assertEquals(ErrorKind.SERVICE, from(cancelled()).kind());
    assertEquals(ErrorKind.THROTTLING, from(cancelled("None", "ThrottlingError")).kind());
    assertEquals(
        ErrorKind.THROTTLING, from(cancelled("ProvisionedThroughputExceeded", "None")).kind());
    assertEquals(
        ErrorKind.CONFLICT, from(cancelled("ThrottlingError", "ConditionalCheckFailed")).kind());
  }

  // The retry kind says how to back off: a throttling answer slows down, another retryable answer
  // backs off further,
  // and a call with no answer is retried soon. A transaction that ran out of capacity is throttling
  // although DynamoDB
  // answers it with HTTP 400, which the SDK would not retry.
  @Test
  void eachRetryableFailureHasItsRetryKind() {
    assertEquals(
        Optional.of(RetryKind.THROTTLING), from(kms("ThrottlingException", 400)).retryKind());
    assertEquals(Optional.of(RetryKind.SERVER), from(kms("KMSInternalException", 503)).retryKind());
    assertEquals(
        Optional.of(RetryKind.SERVER), from(ddb("AccessDeniedException", 500)).retryKind());
    assertEquals(
        Optional.of(RetryKind.TRANSIENT),
        from(SdkClientException.create(
                "Unable to execute HTTP request",
                new java.net.SocketTimeoutException("read timed out")))
            .retryKind());
    assertEquals(
        Optional.of(RetryKind.THROTTLING), from(cancelled("None", "ThrottlingError")).retryKind());
    assertEquals(Optional.empty(), from(cancelled("None", "ConditionalCheckFailed")).retryKind());
    assertEquals(Optional.empty(), from(kms("AccessDeniedException", 400)).retryKind());
    // An exception built with an AWS SDK exception among its causes takes the retry kind from it,
    // however deep.
    assertEquals(
        Optional.of(RetryKind.THROTTLING),
        new ServiceException("m", new IllegalStateException(kms("ThrottlingException", 400)))
            .retryKind());
    assertEquals(
        Optional.empty(), new ServiceException("m", kms("AccessDeniedException", 400)).retryKind());
    // The builder takes it from the cause the same way, unless its retry kind is set.
    assertEquals(
        Optional.of(RetryKind.SERVER),
        ServiceException.builder().cause(kms("KMSInternalException", 503)).build().retryKind());
    assertEquals(
        Optional.empty(),
        ServiceException.builder()
            .retryKind(null)
            .cause(kms("KMSInternalException", 503))
            .build()
            .retryKind());
    // A throttling exception is retryable whatever its cause says.
    assertEquals(
        Optional.of(RetryKind.THROTTLING),
        new ThrottlingException("m", kms("AccessDeniedException", 400)).retryKind());
  }

  // Network and timeout failures are dispatch failures. As in the AWS SDK's default retry strategy,
  // a network
  // failure or an attempt that timed out is retryable; a call whose whole time ran out is not.
  @Test
  void requestsThatFailedToSend() {
    for (SdkException e :
        java.util.Arrays.<SdkException>asList(
            SdkClientException.create(
                "Unable to execute HTTP request",
                new java.net.SocketTimeoutException("read timed out")),
            software.amazon.awssdk.core.exception.ApiCallTimeoutException.create(1000),
            software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException.create(1000))) {
      MaterialProvidersException mapped = from(e);
      assertEquals(ErrorKind.DISPATCH, mapped.kind(), e.getMessage());
      assertEquals(
          !(e instanceof software.amazon.awssdk.core.exception.ApiCallTimeoutException),
          mapped.retryable(),
          e.getMessage());
      assertSame(e, mapped.getCause());
    }
  }

  // The AWS SDK's default retry rules for an answer: 500, 502, 503 and 504, a modeled retryable
  // code, throttling and
  // clock skew are retryable; any other client error is not.
  @Test
  void answersFollowTheSdksDefaultRetryRules() {
    for (int status : new int[] {500, 502, 503, 504}) {
      assertTrue(
          AwsErrors.isRetryable(kms("KMSInternalException", status)), String.valueOf(status));
      assertTrue(from(kms("KMSInternalException", status)).retryable(), String.valueOf(status));
    }
    assertFalse(AwsErrors.isRetryable(kms("KMSInternalException", 501)));
    for (String code :
        new String[] {
          "PriorRequestNotComplete", "RequestTimeout", "RequestTimeoutException", "InternalError"
        }) {
      assertTrue(AwsErrors.isRetryable(kms(code, 400)), code);
    }
    assertTrue(AwsErrors.isRetryable(kms("RequestTimeTooSkewed", 400)));
    assertTrue(AwsErrors.isRetryable(kms("ThrottlingException", 400)));
    assertFalse(AwsErrors.isRetryable(kms("AccessDeniedException", 400)));
    assertFalse(from(kms("AccessDeniedException", 400)).retryable());
    assertFalse(AwsErrors.isRetryable(SdkClientException.create("Unable to load credentials")));
    assertTrue(
        AwsErrors.isRetryable(
            SdkClientException.create(
                "wrapped", new java.io.UncheckedIOException(new java.io.IOException("reset")))));
    assertTrue(
        AwsErrors.isRetryable(
            software.amazon.awssdk.core.exception.RetryableException.create("retry")));
  }

  // A client-side failure the SDK would retry, such as one caused by a RetryableException or an
  // attempt timeout, is a
  // dispatch failure, never a retryable configuration failure.
  @Test
  void aRetryableClientFailureIsNoResponse() {
    for (SdkException e :
        java.util.Arrays.<SdkException>asList(
            SdkClientException.create(
                "x", software.amazon.awssdk.core.exception.RetryableException.create("y")),
            SdkClientException.create(
                "x",
                software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException.create(
                    1000)))) {
      MaterialProvidersException mapped = from(e);
      assertEquals(ErrorKind.DISPATCH, mapped.kind(), e.getCause().toString());
      assertTrue(mapped.retryable(), e.getCause().toString());
    }
  }

  // A client-side failure without a transport cause, such as missing credentials, is configuration
  // and not retryable.
  @Test
  void clientFailuresWithoutATransportCause() {
    SdkException e =
        SdkClientException.create(
            "Unable to load credentials from any of the providers in the chain");
    MaterialProvidersException mapped = from(e);
    assertEquals(ErrorKind.VALIDATION, mapped.kind());
    // A client-side failure carries no service diagnostics, so its whole message is kept.
    assertEquals(
        "Unable to load credentials from any of the providers in the chain (Amazon DynamoDB, DynamoDB table table)",
        mapped.getMessage());
    assertFalse(mapped.retryable());
    assertSame(e, mapped.getCause());
  }

  private static AwsServiceException kms(String code, int status) {
    return KmsException.builder()
        .message(code + " message")
        .statusCode(status)
        .awsErrorDetails(
            AwsErrorDetails.builder().errorCode(code).errorMessage(code + " message").build())
        .build();
  }

  private static AwsServiceException ddb(String code, int status) {
    return DynamoDbException.builder()
        .message(code + " message")
        .statusCode(status)
        .awsErrorDetails(
            AwsErrorDetails.builder().errorCode(code).errorMessage(code + " message").build())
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
        .awsErrorDetails(
            AwsErrorDetails.builder().errorCode("TransactionCanceledException").build())
        .cancellationReasons(reasons)
        .build();
  }
}
