// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class ValidationExceptionTest {

  @Test
  void isAFinalValidationFailureThatIsNotRetryable() {
    ValidationException e = new ValidationException("m");
    assertEquals(ErrorKind.VALIDATION, e.kind());
    assertTrue(Modifier.isFinal(ValidationException.class.getModifiers()));
    assertEquals("m", e.getMessage());
    assertFalse(e.retryable());
  }

  @Test
  void constructorsAndBuilderKeepTheirSettings() {
    IllegalArgumentException cause = new IllegalArgumentException("inner");
    ValidationException withCause = new ValidationException("m", cause);
    assertEquals("m", withCause.getMessage());
    assertSame(cause, withCause.getCause());
    ValidationException built =
        ValidationException.builder().message("b").cause(cause).service(Service.KMS).build();
    assertEquals("b (AWS KMS)", built.getMessage());
    assertSame(cause, built.getCause());
    assertEquals(Optional.of(Service.KMS), built.service());
  }
}
