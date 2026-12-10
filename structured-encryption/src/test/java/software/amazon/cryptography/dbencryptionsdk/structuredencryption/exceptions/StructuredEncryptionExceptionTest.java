// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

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
}
