// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;

class StructuredEncryptionExceptionTest {

  // The MPL exception decides even when another exception sits between it and this one.
  @Test
  void aRetryableMplExceptionDeeperInTheChainMakesItRetryable() {
    ServiceException thrown =
        ServiceException.builder()
            .message("wrapped")
            .cause(
                new IllegalStateException(
                    new software.amazon.cryptography.materialproviders.exceptions
                        .ThrottlingException("slow down")))
            .build();

    assertTrue(thrown.retryable());
  }

  // The first MPL exception decides, not a retryable one further down.
  @Test
  void theFirstMplExceptionInTheChainDecides() {
    AccessDeniedException thrown =
        AccessDeniedException.builder()
            .message("denied")
            .cause(
                new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
                    "denied",
                    new software.amazon.cryptography.materialproviders.exceptions
                        .ThrottlingException("slow down")))
            .build();

    assertFalse(thrown.retryable());
  }

  @Test
  void aChainWithNoMplExceptionIsNotRetryable() {
    InternalException thrown =
        InternalException.builder().message("bug").cause(new IllegalStateException("bug")).build();

    assertFalse(thrown.retryable());
  }

  // The first MPL exception's code wins, read through an exception that sits between them, even
  // when a deeper MPL exception carries a different code.
  @Test
  void theErrorCodeComesFromTheFirstMplExceptionInTheChain() {
    AwsServiceException deeper =
        awsAnswer(
            "ThrottlingException",
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "service", awsAnswer("InternalFailure", null)));
    ThrottlingException thrown =
        ThrottlingException.builder()
            .message("wrapped")
            .cause(
                new IllegalStateException(
                    new software.amazon.cryptography.materialproviders.exceptions
                        .ThrottlingException("slow down", deeper)))
            .build();

    assertEquals(Optional.of("ThrottlingException"), thrown.errorCode());
  }

  @Test
  void aChainWithNoMplExceptionHasNoErrorCode() {
    InternalException thrown =
        InternalException.builder()
            .message("bug")
            .cause(new IllegalStateException("bug", awsAnswer("ThrottlingException", null)))
            .build();

    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // The first MPL exception's request ID wins, read through a non-MPL exception, even when a deeper
  // MPL exception has a different one.
  @Test
  void theRequestIdComesFromTheFirstMplExceptionInTheChain() {
    AwsServiceException deeper =
        awsAnswerWithRequestId(
            "request-1",
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "service", awsAnswerWithRequestId("request-2", null)));
    ThrottlingException thrown =
        ThrottlingException.builder()
            .message("wrapped")
            .cause(
                new IllegalStateException(
                    new software.amazon.cryptography.materialproviders.exceptions
                        .ThrottlingException("slow down", deeper)))
            .build();

    assertEquals(Optional.of("request-1"), thrown.requestId());
  }

  @Test
  void aChainWithNoMplExceptionHasNoRequestId() {
    InternalException thrown =
        InternalException.builder()
            .message("bug")
            .cause(new IllegalStateException("bug", awsAnswerWithRequestId("request-1", null)))
            .build();

    assertEquals(Optional.empty(), thrown.requestId());
  }

  // Throwable.initCause refuses only an exception as its own cause, so a chain can loop.
  @Test
  @Timeout(value = 5, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void aCauseChainThatLoopsEnds() {
    IllegalStateException first = new IllegalStateException("first");
    IllegalStateException second = new IllegalStateException("second", first);
    first.initCause(second);
    InternalException thrown = InternalException.builder().message("bug").cause(first).build();

    assertFalse(thrown.retryable());
  }

  private static AwsServiceException awsAnswer(String errorCode, Throwable cause) {
    return AwsServiceException.builder()
        .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).build())
        .cause(cause)
        .build();
  }

  private static AwsServiceException awsAnswerWithRequestId(String requestId, Throwable cause) {
    return AwsServiceException.builder().requestId(requestId).cause(cause).build();
  }
}
