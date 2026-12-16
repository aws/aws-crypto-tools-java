// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class StructuredEncryptionExceptionTest {

  // The MPL exception decides even when another exception sits between it and this one.
  @Test
  void aRetryableMplExceptionDeeperInTheChainMakesItRetryable() {
    ServiceException thrown = ServiceException
      .builder()
      .message("wrapped")
      .cause(
        new IllegalStateException(
          new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException("slow down")
        )
      )
      .build();

    assertTrue(thrown.retryable());
  }

  // The first MPL exception decides, not a retryable one further down.
  @Test
  void theFirstMplExceptionInTheChainDecides() {
    AccessDeniedException thrown = AccessDeniedException
      .builder()
      .message("denied")
      .cause(
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
          "denied",
          new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException("slow down")
        )
      )
      .build();

    assertFalse(thrown.retryable());
  }

  @Test
  void aChainWithNoMplExceptionIsNotRetryable() {
    InternalException thrown = InternalException
      .builder()
      .message("bug")
      .cause(new IllegalStateException("bug"))
      .build();

    assertFalse(thrown.retryable());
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

  // A failure StructuredEncryption detected itself, or one without an AWS answer, has no error code.
  @Test
  void errorCodeIsEmptyUnlessSet() {
    assertEquals(Optional.empty(), InternalException.builder().message("bug").build().errorCode());
    assertEquals(Optional.empty(), ServiceException.builder().message("m").errorCode(null).build().errorCode());
    assertEquals(
      Optional.of("KMSInternalException"),
      ServiceException.builder().message("m").errorCode("KMSInternalException").build().errorCode()
    );
  }
}
