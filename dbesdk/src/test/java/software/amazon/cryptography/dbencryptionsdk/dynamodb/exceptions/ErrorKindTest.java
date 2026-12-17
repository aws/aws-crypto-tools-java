// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;

/**
 * Each exception class has exactly one {@link ErrorKind}, named after the class, and every kind has
 * a class; the accessors return an empty {@code Optional} when a detail doesn't apply, and read the
 * AWS error code and request ID from the AWS SDK exception among the causes.
 */
class ErrorKindTest {

  // Every concrete DynamoDbEncryptionException in the library's exceptions package, found from the
  // class files, so a class added without a kind fails here.
  @Test
  void everyExceptionClassHasTheKindNamedAfterItAndEveryKindHasOneClass() throws Exception {
    Map<ErrorKind, Class<?>> classOfKind = new EnumMap<>(ErrorKind.class);
    for (JavaClass type :
        new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages(DynamoDbEncryptionException.class.getPackage().getName())) {
      Class<?> exceptionClass = type.reflect();
      if (!DynamoDbEncryptionException.class.isAssignableFrom(exceptionClass)
          || Modifier.isAbstract(exceptionClass.getModifiers())) {
        continue;
      }
      DynamoDbEncryptionException built = build(exceptionClass);
      assertSame(exceptionClass, built.getClass());
      ErrorKind kind = built.kind();
      assertEquals(kindName(exceptionClass), kind.name(), exceptionClass.getName());
      Class<?> earlier = classOfKind.put(kind, exceptionClass);
      assertEquals(null, earlier, kind + " has two classes");
    }
    assertEquals(EnumSet.allOf(ErrorKind.class), classOfKind.keySet());
  }

  private static DynamoDbEncryptionException build(Class<?> exceptionClass) throws Exception {
    Object builder = exceptionClass.getMethod("builder").invoke(null);
    return ((DynamoDbEncryptionException.Builder) builder).build();
  }

  // ValidationException -> VALIDATION, NoMatchingDataKeyException -> NO_MATCHING_DATA_KEY.
  private static String kindName(Class<?> exceptionClass) {
    String name = exceptionClass.getSimpleName().replaceFirst("Exception$", "");
    return name.replaceAll("([a-z])([A-Z])", "$1_$2").toUpperCase(java.util.Locale.ROOT);
  }

  @Test
  void detailsThatDontApplyAreEmpty() {
    ServiceException bare = ServiceException.builder().message("failed").build();
    assertEquals(Optional.empty(), bare.service());
    assertEquals(Optional.empty(), bare.resource());
    assertEquals(Optional.empty(), bare.errorCode());
    assertEquals(Optional.empty(), bare.requestId());
    assertEquals(Optional.empty(), bare.retryKind());
    assertFalse(bare.retryable());
    assertEquals(Optional.empty(), bare.findCause(Throwable.class));
    assertTrue(bare.failures().isEmpty());
    assertThrowsExactly(UnsupportedOperationException.class, () -> bare.failures().add(bare));
  }

  @Test
  void setDetailsArePresent() {
    KmsKeyResource key = KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k");
    ThrottlingException throttled =
        ThrottlingException.builder()
            .service(Service.KMS)
            .resource(key)
            .retryKind(RetryKind.THROTTLING)
            .build();
    assertEquals(Optional.of(Service.KMS), throttled.service());
    assertEquals(Optional.of(key), throttled.resource());
    assertEquals(Optional.of(RetryKind.THROTTLING), throttled.retryKind());
    assertTrue(throttled.retryable());
    // The builder copies the list it is given.
    java.util.List<DynamoDbEncryptionException> attempts =
        new java.util.ArrayList<>(Collections.singletonList(throttled));
    ServiceException several = ServiceException.builder().failures(attempts).build();
    attempts.clear();
    assertEquals(Collections.singletonList(throttled), several.failures());
  }

  // The AWS SDK exception can be the cause or further down the cause chain.
  @Test
  void errorCodeAndRequestIdComeFromTheAwsSdkExceptionAmongTheCauses() {
    AwsServiceException aws = aws("InvalidCiphertextException");
    ServiceException direct = ServiceException.builder().cause(aws).build();
    assertEquals(Optional.of("InvalidCiphertextException"), direct.errorCode());
    assertEquals(Optional.of("request-1"), direct.requestId());
    ServiceException nested =
        ServiceException.builder().cause(new IllegalStateException("between", aws)).build();
    assertEquals(Optional.of("InvalidCiphertextException"), nested.errorCode());
    assertEquals(Optional.of("request-1"), nested.requestId());
    assertSame(aws, nested.findCause(AwsServiceException.class).get());
  }

  // An AWS answer with no error details has a request ID but no error code; a client-side SDK
  // failure has neither.
  @Test
  void anAnswerWithoutErrorDetailsOrAClientFailureHasNoErrorCode() {
    ServiceException noDetails =
        ServiceException.builder()
            .cause(AwsServiceException.builder().requestId("request-2").build())
            .build();
    assertEquals(Optional.empty(), noDetails.errorCode());
    assertEquals(Optional.of("request-2"), noDetails.requestId());
    NoResponseException clientSide =
        NoResponseException.builder().cause(SdkClientException.create("timed out")).build();
    assertEquals(Optional.empty(), clientSide.errorCode());
    assertEquals(Optional.empty(), clientSide.requestId());
    assertTrue(clientSide.findCause(SdkClientException.class).isPresent());
  }

  // findCause returns the first match walking down the causes, and stops on a cycle.
  @Test
  @Timeout(10)
  void findCauseReturnsTheFirstMatchAndStopsOnACycle() {
    IllegalArgumentException outer = new IllegalArgumentException("outer");
    IllegalArgumentException inner = new IllegalArgumentException("inner");
    outer.initCause(inner);
    InternalException thrown = InternalException.builder().cause(outer).build();
    assertSame(outer, thrown.findCause(IllegalArgumentException.class).get());

    // Suppressed exceptions are not searched, in this exception or in its causes.
    IllegalArgumentException cause = new IllegalArgumentException("cause");
    cause.addSuppressed(aws("InvalidCiphertextException"));
    InternalException suppressedOnly = InternalException.builder().cause(cause).build();
    suppressedOnly.addSuppressed(aws("InvalidCiphertextException"));
    assertEquals(Optional.empty(), suppressedOnly.findCause(AwsServiceException.class));

    CycleException first = new CycleException();
    CycleException second = new CycleException();
    first.cause = second;
    second.cause = first;
    InternalException cyclic = InternalException.builder().cause(first).build();
    assertEquals(Optional.empty(), cyclic.findCause(AwsServiceException.class));
  }

  // initCause refuses a cycle, so this exception reports one by overriding getCause.
  private static final class CycleException extends RuntimeException {

    private static final long serialVersionUID = 1L;
    private transient Throwable cause;

    @Override
    public synchronized Throwable getCause() {
      return cause;
    }
  }

  // Expired, invalid or missing-signature credentials are denials about the credentials; a denial
  // of access to a key is not.
  @Test
  void isCredentialsIsTrueOnlyForACredentialsErrorCode() {
    for (String code :
        new String[] {
          "ExpiredTokenException",
          "UnrecognizedClientException",
          "InvalidSignatureException",
          "IncompleteSignature",
          "IncompleteSignatureException",
          "MissingAuthenticationTokenException",
        }) {
      assertTrue(AccessDeniedException.builder().cause(aws(code)).build().isCredentials(), code);
    }
    for (String code :
        new String[] {"AccessDeniedException", "NotAuthorized", "InvalidGrantTokenException"}) {
      assertFalse(AccessDeniedException.builder().cause(aws(code)).build().isCredentials(), code);
    }
    assertFalse(AccessDeniedException.builder().build().isCredentials());
  }

  private static AwsServiceException aws(String errorCode) {
    return AwsServiceException.builder()
        .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).build())
        .requestId("request-1")
        .build();
  }

  // An exception built with failures() reports the service and resource its attempts share, not
  // the ones set on its builder.
  @Test
  void aFailureBuiltWithAttemptsReportsOnlyWhatTheyShare() {
    DynamoDbEncryptionException attempt =
        ServiceException.builder()
            .message("a")
            .service(Service.KMS)
            .resource(KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/a"))
            .build();
    DynamoDbEncryptionException other =
        ServiceException.builder().message("b").service(Service.KMS).build();
    DynamoDbEncryptionException built =
        ServiceException.builder()
            .message("m")
            .service(Service.DYNAMODB)
            .resource(KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/set"))
            .failures(Arrays.asList(attempt, other))
            .build();
    assertEquals(Optional.of(Service.KMS), built.service());
    assertEquals(Optional.empty(), built.resource());
  }
}
