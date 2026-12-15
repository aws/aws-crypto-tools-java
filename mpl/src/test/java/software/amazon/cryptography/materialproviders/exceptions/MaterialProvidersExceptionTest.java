// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkException;

class MaterialProvidersExceptionTest {

  /** A stand-in for the library's exception classes, which come with their own kinds. */
  static final class SampleException extends MaterialProvidersException {

    private static final long serialVersionUID = 1L;

    private SampleException(Builder b) {
      super(b);
    }

    static Builder builder() {
      return new Builder(null);
    }

    static Builder retryableBuilder() {
      return new Builder(RetryKind.THROTTLING);
    }

    @Override
    public ErrorKind kind() {
      return ErrorKind.SERVICE;
    }

    static final class Builder extends AbstractBuilder<Builder, SampleException> {

      private Builder(RetryKind defaultRetryKind) {
        super(defaultRetryKind);
      }

      @Override
      Builder self() {
        return this;
      }

      @Override
      public SampleException build() {
        return new SampleException(this);
      }
    }
  }

  /** A minimal resource type, standing in for the library's own. */
  static final class SampleResource extends Resource {

    private static final long serialVersionUID = 1L;

    @Override
    public ResourceType type() {
      return ResourceType.KEYRING;
    }

    @Override
    public String toString() {
      return "keyring my-keyring";
    }
  }

  private static AwsServiceException awsError(String code, String requestId) {
    return AwsServiceException.builder()
        .message("aws says no")
        .requestId(requestId)
        .awsErrorDetails(
            AwsErrorDetails.builder().errorCode(code).errorMessage("aws says no").build())
        .build();
  }

  @Test
  void rootIsARuntimeExceptionAndNotAnSdkException() {
    assertTrue(RuntimeException.class.isAssignableFrom(MaterialProvidersException.class));
    assertFalse(SdkException.class.isAssignableFrom(MaterialProvidersException.class));
  }

  @Test
  void rootCannotBeSubclassedOutsideThePackage() {
    for (Constructor<?> c : MaterialProvidersException.class.getDeclaredConstructors()) {
      int m = c.getModifiers();
      assertFalse(Modifier.isPublic(m) || Modifier.isProtected(m), c.toString());
    }
    for (Constructor<?> c :
        MaterialProvidersException.AbstractBuilder.class.getDeclaredConstructors()) {
      int m = c.getModifiers();
      assertFalse(Modifier.isPublic(m) || Modifier.isProtected(m), c.toString());
    }
  }

  @Test
  void builderKeepsMessageCauseServiceAndResource() {
    IllegalArgumentException cause = new IllegalArgumentException("inner");
    SampleResource resource = new SampleResource();
    MaterialProvidersException e =
        SampleException.builder()
            .message("outer")
            .cause(cause)
            .service(Service.KMS)
            .resource(resource)
            .build();
    assertEquals("outer (AWS KMS, keyring my-keyring)", e.getMessage());
    assertSame(cause, e.getCause());
    assertEquals(Optional.of(Service.KMS), e.service());
    assertEquals(Optional.of(resource), e.resource());
    assertEquals(ErrorKind.SERVICE, e.kind());
  }

  @Test
  void theMessageAppendsTheDetailsThatArePresent() {
    assertEquals("m", SampleException.builder().message("m").build().getMessage());
    assertEquals(
        "m (AWS KMS)",
        SampleException.builder().message("m").service(Service.KMS).build().getMessage());
    assertEquals(
        "m (keyring my-keyring)",
        SampleException.builder().message("m").resource(new SampleResource()).build().getMessage());
    assertEquals(
        "m (AccessDeniedException, Request ID: req-1)",
        SampleException.builder()
            .message("m")
            .cause(awsError("AccessDeniedException", "req-1"))
            .build()
            .getMessage());
  }

  @Test
  void theDetailsFollowAFixedOrder() {
    MaterialProvidersException all =
        SampleException.builder()
            .message("KMS Decrypt was denied")
            .service(Service.KMS)
            .resource(new SampleResource())
            .cause(new RuntimeException("wrapper", awsError("AccessDeniedException", "req-1")))
            .build();
    String expected =
        "KMS Decrypt was denied (AWS KMS, keyring my-keyring, AccessDeniedException, Request ID: req-1)";
    assertEquals(expected, all.getMessage());
    assertTrue(all.toString().endsWith(": " + expected));
  }

  @Test
  void anAwsErrorWithoutACodeOrRequestIdAddsNeither() {
    AwsServiceException bare = AwsServiceException.builder().message("aws says no").build();
    MaterialProvidersException e =
        SampleException.builder().message("m").service(Service.KMS).cause(bare).build();
    assertEquals("m (AWS KMS)", e.getMessage());
  }

  @Test
  void withoutAMessageTheDetailsStandAloneOrTheMessageIsNull() {
    assertNull(SampleException.builder().build().getMessage());
    assertEquals(
        "(Amazon DynamoDB)",
        SampleException.builder().service(Service.DYNAMODB).build().getMessage());
  }

  @Test
  void everyResourceTypeMustNameItself() throws Exception {
    assertTrue(Modifier.isAbstract(Resource.class.getDeclaredMethod("toString").getModifiers()));
  }

  @Test
  void accessorsAreEmptyWhenTheyDoNotApply() {
    MaterialProvidersException e = SampleException.builder().build();
    assertEquals(Optional.empty(), e.service());
    assertEquals(Optional.empty(), e.resource());
    assertEquals(Optional.empty(), e.errorCode());
    assertEquals(Optional.empty(), e.requestId());
    assertEquals(Optional.empty(), e.retryKind());
    assertFalse(e.retryable());
  }

  @Test
  void theDefaultRetryKindCanBeOverridden() {
    assertEquals(
        Optional.of(RetryKind.THROTTLING), SampleException.retryableBuilder().build().retryKind());
    assertTrue(SampleException.retryableBuilder().build().retryable());
    assertFalse(SampleException.retryableBuilder().retryKind(null).build().retryable());
    assertEquals(
        Optional.of(RetryKind.SERVER),
        SampleException.builder().retryKind(RetryKind.SERVER).build().retryKind());
  }

  @Test
  void anInterruptAnywhereInTheChainIsNeverRetryable() {
    InterruptedException interrupted = new InterruptedException();
    assertFalse(SampleException.retryableBuilder().cause(interrupted).build().retryable());
    assertFalse(
        SampleException.retryableBuilder()
            .cause(new RuntimeException(interrupted))
            .build()
            .retryable());
    RuntimeException withSuppressed = new RuntimeException("outer");
    withSuppressed.addSuppressed(interrupted);
    assertFalse(SampleException.retryableBuilder().cause(withSuppressed).build().retryable());
  }

  @Test
  void errorCodeAndRequestIdComeFromTheAwsSdkExceptionInTheCauseChain() {
    AwsServiceException aws = awsError("AccessDeniedException", "req-1");
    MaterialProvidersException direct = SampleException.builder().cause(aws).build();
    assertEquals(Optional.of("AccessDeniedException"), direct.errorCode());
    assertEquals(Optional.of("req-1"), direct.requestId());
    MaterialProvidersException nested =
        SampleException.builder().cause(new RuntimeException("wrapper", aws)).build();
    assertEquals(Optional.of("AccessDeniedException"), nested.errorCode());
    assertEquals(Optional.of("req-1"), nested.requestId());
  }

  @Test
  void findCauseSearchesCausesAndSuppressedDepthFirst() {
    IllegalStateException deep = new IllegalStateException("deep");
    RuntimeException middle = new RuntimeException("middle", deep);
    RuntimeException other = new RuntimeException("other");
    other.addSuppressed(middle);
    MaterialProvidersException e = SampleException.builder().cause(other).build();
    assertSame(other, e.findCause(RuntimeException.class).get());
    assertSame(deep, e.findCause(IllegalStateException.class).get());
    assertEquals(Optional.empty(), e.findCause(UnsupportedOperationException.class));
  }

  @Test
  void findCauseSearchesTheCauseChainBeforeSuppressedExceptions() {
    IllegalStateException inCauseChain = new IllegalStateException("in the cause chain");
    IllegalStateException suppressed = new IllegalStateException("suppressed");
    RuntimeException cause =
        new RuntimeException("cause", new RuntimeException("middle", inCauseChain));
    MaterialProvidersException e = SampleException.builder().cause(cause).build();
    e.addSuppressed(suppressed);
    assertSame(inCauseChain, e.findCause(IllegalStateException.class).get());
  }

  @Test
  void findCauseSurvivesCycles() {
    RuntimeException a = new RuntimeException("a");
    RuntimeException b = new RuntimeException("b", a);
    a.addSuppressed(b);
    MaterialProvidersException e = SampleException.builder().cause(b).build();
    assertEquals(Optional.empty(), e.findCause(IllegalStateException.class));
  }

  @Test
  void findCauseRejectsANullType() {
    MaterialProvidersException e = SampleException.builder().build();
    assertThrows(NullPointerException.class, () -> e.findCause(null));
  }

  @Test
  void survivesSerialization() throws Exception {
    MaterialProvidersException e =
        SampleException.builder()
            .message("m")
            .service(Service.DYNAMODB)
            .resource(new SampleResource())
            .retryKind(RetryKind.TRANSIENT)
            .build();
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(e);
    }
    MaterialProvidersException back;
    try (ObjectInputStream in =
        new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      back = (MaterialProvidersException) in.readObject();
    }
    assertEquals("m (Amazon DynamoDB, keyring my-keyring)", back.getMessage());
    assertEquals(Optional.of(Service.DYNAMODB), back.service());
    assertEquals(Optional.of(RetryKind.TRANSIENT), back.retryKind());
    assertEquals(ResourceType.KEYRING, back.resource().get().type());
  }
}
