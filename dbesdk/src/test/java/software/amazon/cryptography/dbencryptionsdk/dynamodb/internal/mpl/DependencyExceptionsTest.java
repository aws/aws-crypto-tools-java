// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import java.lang.reflect.Modifier;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.exceptions.ErrorKind;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;

/**
 * Every concrete {@code StructuredEncryptionException} and Material Providers Library (MPL)
 * {@code MaterialProvidersException} class, and every MPL kind, has a chosen DB-ESDK class. The classes are found from the class files, so a class
 * or kind a dependency adds later fails here until someone decides its DB-ESDK class, instead of
 * reaching callers as an {@code InternalException} nobody chose.
 */
class DependencyExceptionsTest {

  private static final Map<ErrorKind, Class<? extends DynamoDbEncryptionException>> MPL_KINDS = Map.ofEntries(
      Map.entry(ErrorKind.VALIDATION, ValidationException.class),
      Map.entry(ErrorKind.INVALID_MATERIALS, InvalidMaterialsException.class),
      Map.entry(ErrorKind.ENCRYPTION_CONTEXT_MISMATCH, VerificationFailedException.class),
      Map.entry(ErrorKind.NO_MATCHING_DATA_KEY, NoMatchingDataKeyException.class),
      Map.entry(ErrorKind.CRYPTOGRAPHIC, VerificationFailedException.class),
      Map.entry(ErrorKind.ACCESS_DENIED, AccessDeniedException.class),
      Map.entry(ErrorKind.RESOURCE_NOT_FOUND, ResourceNotFoundException.class),
      Map.entry(ErrorKind.THROTTLING, ThrottlingException.class),
      Map.entry(ErrorKind.CONFLICT, ServiceException.class),
      Map.entry(ErrorKind.SERVICE, ServiceException.class),
      Map.entry(ErrorKind.DISPATCH, NoResponseException.class),
      // The MPL declares the kind but raises it nowhere; a caller's component's exception passes unchanged.
      Map.entry(ErrorKind.CUSTOM_COMPONENT, InternalException.class),
      Map.entry(ErrorKind.INTERNAL, InternalException.class)
  );

  private static final Map<String, Class<? extends DynamoDbEncryptionException>> STRUCTURED_ENCRYPTION_CLASSES = Map.ofEntries(
    Map.entry("AccessDeniedException", AccessDeniedException.class),
    Map.entry("EncryptionContextMismatchException", VerificationFailedException.class),
    Map.entry("InternalException", InternalException.class),
    Map.entry("InvalidMaterialsException", InvalidMaterialsException.class),
    Map.entry("MalformedHeaderOrFooterException", MalformedHeaderOrFooterException.class),
    Map.entry("NoMatchingDataKeyException", NoMatchingDataKeyException.class),
    Map.entry("NoResponseException", NoResponseException.class),
    Map.entry("ResourceNotFoundException", ResourceNotFoundException.class),
    Map.entry("SecurityProviderException", SecurityProviderException.class),
    Map.entry("ServiceException", ServiceException.class),
    Map.entry("ThrottlingException", ThrottlingException.class),
    Map.entry("ValidationException", ValidationException.class),
    Map.entry("VerificationFailedException", VerificationFailedException.class)
  );

  private static List<Class<?>> concreteSubclasses(Class<?> root) {
    return new ClassFileImporter()
      .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
      .importPackages(root.getPackageName())
      .stream()
      .map(JavaClass::reflect)
      .filter(type -> root.isAssignableFrom(type) && !Modifier.isAbstract(type.getModifiers()))
      .toList();
  }

  @Test
  void everyMplKindHasAChosenDbEsdkClass() {
    assertEquals(EnumSet.allOf(ErrorKind.class), MPL_KINDS.keySet());
  }

  @Test
  void everyMplExceptionClassConvertsToTheClassOfItsKind() throws Exception {
    Set<ErrorKind> converted = EnumSet.noneOf(ErrorKind.class);
    for (Class<?> type : concreteSubclasses(MaterialProvidersException.class)) {
      MaterialProvidersException mpl = type == software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException.class
        ? new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException("m", List.of())
        : (MaterialProvidersException) type.getConstructor(String.class).newInstance("m");

      DynamoDbEncryptionException dbEsdk = MplFailures.fromMpl(mpl);

      assertSame(MPL_KINDS.get(mpl.kind()), dbEsdk.getClass(), type.getName());
      assertSame(mpl, dbEsdk.getCause(), type.getName());
      assertEquals("m", dbEsdk.getMessage(), type.getName());
      converted.add(mpl.kind());
    }
    // CUSTOM_COMPONENT has no MPL class: the MPL declares the kind and raises it nowhere.
    assertEquals(EnumSet.complementOf(EnumSet.of(ErrorKind.CUSTOM_COMPONENT)), converted);
  }

  // A converted MPL exception copies the MPL's message, which ends with its service, resource,
  // error code and request ID, and carries each of them as the DB-ESDK's own types.
  @Test
  void anMplFailureKeepsItsMessageAndDetails() {
    AwsServiceException answer = AwsServiceException
      .builder()
      .message("slow down")
      .statusCode(503)
      .requestId("r-1")
      .awsErrorDetails(AwsErrorDetails.builder().errorCode("KMSInternalException").build())
      .build();
    software.amazon.cryptography.materialproviders.exceptions.ServiceException mpl =
      new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
        "KMS failed",
        answer,
        software.amazon.cryptography.materialproviders.exceptions.Service.KMS,
        software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k")
      );

    DynamoDbEncryptionException converted = MplFailures.fromMpl(mpl);

    assertSame(ServiceException.class, converted.getClass());
    assertEquals(
      "KMS failed (AWS KMS, KMS key arn:aws:kms:us-west-2:111122223333:key/k, KMSInternalException, Request ID: r-1)",
      converted.getMessage()
    );
    assertEquals(Optional.of(Service.KMS), converted.service());
    assertEquals(Optional.of(KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k")), converted.resource());
    assertEquals(Optional.of("KMSInternalException"), converted.errorCode());
    assertEquals(Optional.of("r-1"), converted.requestId());
    assertEquals(Optional.of(RetryKind.SERVER), converted.retryKind());
  }

  @Test
  void everyStructuredEncryptionExceptionClassConvertsToItsChosenClass() throws Exception {
    Set<String> found = new HashSet<>();
    for (Class<?> type : concreteSubclasses(StructuredEncryptionException.class)) {
      found.add(type.getSimpleName());
      StructuredEncryptionException.Builder<?, ?> builder =
        (StructuredEncryptionException.Builder<?, ?>) type.getMethod("builder").invoke(null);
      StructuredEncryptionException failure = builder.message("m").build();

      DynamoDbEncryptionException converted = MplFailures.fromStructuredEncryption(failure);

      assertSame(STRUCTURED_ENCRYPTION_CLASSES.get(type.getSimpleName()), converted.getClass(), type.getName());
      assertSame(failure, converted.getCause(), type.getName());
      assertEquals("m", converted.getMessage(), type.getName());
    }
    assertEquals(STRUCTURED_ENCRYPTION_CLASSES.keySet(), found);
  }
}
