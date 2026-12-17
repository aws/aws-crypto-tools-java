// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * When every attempt to decrypt an item's data key fails, each attempt is a DB-ESDK exception of
 * its own kind in {@code failures()}, and the thrown exception takes the kind and retry kind of the
 * attempt that decides, and only the details every attempt shares. The attempt that decides is: the
 * only one; the first retryable one; the first, when all share a kind; otherwise the first of the
 * first kind in the priority order ACCESS_DENIED, RESOURCE_NOT_FOUND, THROTTLING, NO_RESPONSE,
 * SERVICE, INVALID_MATERIALS, VERIFICATION_FAILED, SECURITY_PROVIDER, NO_MATCHING_DATA_KEY, then
 * any other kind.
 */
class MultiAttemptKindTest {

  private static final String KEY_ARN = "arn:aws:kms:us-west-2:111122223333:key/k";
  private static final software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource
      KEY = software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of(KEY_ARN);
  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").build();
  private static final Map<String, AttributeValue> ITEM =
      TestMaps.mapOf(
          "pk", AttributeValue.fromS("key"),
          "secret", AttributeValue.fromS("hidden"));
  private static final Keyring WRITER = rawAes("writer", (byte) 1);

  // PR #16 NoMatchingDataKeyExample: a multi keyring with a key for another key name and the
  // writer's key name with the wrong key. Neither is retryable and they differ, so the order
  // decides: VERIFICATION_FAILED before NO_MATCHING_DATA_KEY.
  @Test
  void aRealMultiKeyringWhoseKeysAllFailIsTheFailedDecryption() {
    Map<String, AttributeValue> encrypted = encryptor(WRITER).encryptItem(ITEM).encryptedItem();
    Keyring reader =
        MultiKeyring.builder()
            .generator(rawAes("other", (byte) 1))
            .childKeyrings(Collections.singletonList(rawAes("writer", (byte) 2)))
            .build();
    VerificationFailedException thrown =
        assertThrowsExactly(
            VerificationFailedException.class, () -> encryptor(reader).decryptItem(encrypted));
    assertEquals(
        Arrays.asList(ErrorKind.NO_MATCHING_DATA_KEY, ErrorKind.VERIFICATION_FAILED),
        kinds(thrown));
    // The JCE exception AES-GCM threw is in the failed attempt's chain.
    assertInstanceOf(AEADBadTagException.class, thrown.failures().get(1).getCause().getCause());
    assertFalse(thrown.retryable());
  }

  @Test
  void attemptsThatShareAKindHaveThatKind() {
    ServiceException thrown =
        decryptFailing(
            ServiceException.class,
            mplService("KMSInternalException", 0, "request-1"),
            mplService("DisabledException", 0, "request-2"));
    assertEquals(Arrays.asList(ErrorKind.SERVICE, ErrorKind.SERVICE), kinds(thrown));
    assertEquals(Optional.of("request-1"), thrown.failures().get(0).requestId());
    // The attempts' request IDs and error codes differ, so the thrown exception has none.
    assertEquals(Optional.empty(), thrown.requestId());
    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // ACCESS_DENIED comes first in the order, wherever it was tried. The attempts name different
  // resources, so the thrown exception names none.
  @Test
  void accessDeniedDecidesAmongAttemptsThatAreNotRetryable() {
    AccessDeniedException thrown =
        decryptFailing(
            AccessDeniedException.class,
            new software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException(
                "no branch key",
                null,
                Service.DYNAMODB,
                software.amazon.cryptography.materialproviders.exceptions.BranchKeyResource.of(
                    "bk")),
            new software.amazon.cryptography.materialproviders.exceptions
                .NoMatchingDataKeyException("for another key"),
            new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
                "denied", aws("AccessDeniedException", 400, "request-3"), Service.KMS, KEY));
    assertEquals(
        Arrays.asList(
            ErrorKind.RESOURCE_NOT_FOUND, ErrorKind.NO_MATCHING_DATA_KEY, ErrorKind.ACCESS_DENIED),
        kinds(thrown));
    assertEquals(Optional.of(KmsKeyResource.of(KEY_ARN)), thrown.failures().get(2).resource());
    assertEquals(Optional.empty(), thrown.resource());
    assertEquals(Optional.empty(), thrown.service());
    assertEquals(Optional.of("request-3"), thrown.failures().get(2).requestId());
  }

  // Attempts that all have the same AWS answer: the thrown exception has its error code and request
  // ID, read through failures(), which is where the attempts are.
  @Test
  void attemptsWithTheSameAwsAnswerShareItsErrorCodeAndRequestId() {
    ServiceException thrown =
        decryptFailing(
            ServiceException.class,
            mplService("KMSInternalException", 0, "same"),
            mplService("KMSInternalException", 0, "same"));
    assertEquals(Optional.of("KMSInternalException"), thrown.errorCode());
    assertEquals(Optional.of("same"), thrown.requestId());
    assertEquals(Optional.empty(), thrown.findCause(AwsServiceException.class));
  }

  // Each step of the order, against the next kind in it.
  @Test
  void eachKindInTheOrderComesBeforeTheNext() {
    decryptFailing(
        ResourceNotFoundException.class,
        mplService("KMSInternalException", 0, "r"),
        new software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException(
            "gone", null, Service.KMS, KEY));
    decryptFailing(
        ServiceException.class,
        new software.amazon.cryptography.materialproviders.exceptions.InvalidMaterialsException(
            "bad"),
        mplService("KMSInternalException", 0, "r"));
    decryptFailing(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException
            .class,
        new software.amazon.cryptography.materialproviders.exceptions.CryptographicException("tag"),
        new software.amazon.cryptography.materialproviders.exceptions.InvalidMaterialsException(
            "bad"));
    decryptFailing(
        VerificationFailedException.class,
        new software.amazon.cryptography.materialproviders.exceptions.CryptographicException(
            "no GCM", new java.security.NoSuchAlgorithmException("no GCM")),
        new software.amazon.cryptography.materialproviders.exceptions.CryptographicException(
            "tag"));
    decryptFailing(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException
            .class,
        new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
            "for another key"),
        new software.amazon.cryptography.materialproviders.exceptions.CryptographicException(
            "no GCM", new java.security.NoSuchAlgorithmException("no GCM")));
  }

  // THROTTLING and NO_RESPONSE in the order: a throttled call is retryable unless the thread was
  // interrupted, and a call that got no answer unless its whole time ran out.
  @Test
  void throttlingAndNoResponseHaveTheirPlacesInTheOrder() {
    decryptFailing(ResourceNotFoundException.class, interruptedThrottling(), notFound());
    decryptFailing(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException.class,
        outOfTime(),
        interruptedThrottling());
    decryptFailing(
        NoResponseException.class, mplService("KMSInternalException", 0, "r"), outOfTime());
  }

  // The first of several retryable attempts decides, whatever its kind.
  @Test
  void theFirstOfSeveralRetryableAttemptsDecides() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow", aws("ThrottlingException", 400, "t"), Service.KMS, KEY);
    decryptFailing(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException.class,
        throttled,
        mplService("KMSInternalException", 503, "s"));
    ServiceException unavailable =
        decryptFailing(
            ServiceException.class, mplService("KMSInternalException", 503, "s"), throttled);
    assertEquals(Optional.of(RetryKind.SERVER), unavailable.retryKind());
  }

  // A keyring that tried nothing reports no attempts; a caller's exception that wraps a retryable
  // AWS SDK exception is a failed attempt that is not retryable.
  @Test
  void noAttemptsAndACallersWrappedRetryableExceptionAreNotRetryable() {
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException
        none =
            decryptFailing(
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions
                    .NoMatchingDataKeyException.class);
    assertTrue(none.failures().isEmpty());
    assertFalse(none.retryable());
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException
        wrapped =
            decryptFailing(
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions
                    .NoMatchingDataKeyException.class,
                new IllegalStateException(
                    "my keyring",
                    software.amazon.awssdk.core.exception.RetryableException.create("reset")),
                new software.amazon.cryptography.materialproviders.exceptions
                    .NoMatchingDataKeyException("for another key"));
    assertEquals(
        Arrays.asList(ErrorKind.CUSTOM_COMPONENT, ErrorKind.NO_MATCHING_DATA_KEY), kinds(wrapped));
    assertFalse(wrapped.retryable());
  }

  // Attempts that share a kind the order doesn't list. Only the first names a resource, so the
  // thrown exception names none.
  @Test
  void attemptsThatShareAnUnlistedKindKeepOnlySharedDetails() {
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException thrown =
        decryptFailing(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException
                .class,
            new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
                "first", null, Service.KMS, KEY),
            new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
                "second"));
    assertEquals(Optional.empty(), thrown.resource());
    assertEquals(Optional.empty(), thrown.service());
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind.VALIDATION,
        thrown.kind());
  }

  // Attempts at two KMS keys share the service but not the key.
  @Test
  void attemptsAtTwoKeysShareOnlyTheService() {
    ServiceException thrown =
        decryptFailing(
            ServiceException.class,
            mplService("KMSInternalException", 0, "request-1"),
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "KMS failed",
                aws("KMSInternalException", 0, "request-2"),
                Service.KMS,
                software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of(
                    KEY_ARN + "-other")));
    assertEquals(
        Optional.of(software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
        thrown.service());
    assertEquals(Optional.empty(), thrown.resource());
  }

  // Attempts at the same KMS key: the thrown exception names the service and the key. The retry
  // kind is still the deciding attempt's.
  @Test
  void attemptsAtTheSameKeyShareTheServiceAndTheKey() {
    ServiceException thrown =
        decryptFailing(
            ServiceException.class,
            mplService("KMSInternalException", 0, "request-1"),
            mplService("KMSInternalException", 503, "request-2"));
    assertEquals(
        Optional.of(software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
        thrown.service());
    assertEquals(Optional.of(KmsKeyResource.of(KEY_ARN)), thrown.resource());
    assertEquals(Optional.of("KMSInternalException"), thrown.errorCode());
    assertEquals(Optional.empty(), thrown.requestId());
    assertEquals(Optional.of(RetryKind.SERVER), thrown.retryKind());
  }

  private static software.amazon.cryptography.materialproviders.exceptions.ThrottlingException
      interruptedThrottling() {
    return new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
        "cancelled", new InterruptedException());
  }

  private static software.amazon.cryptography.materialproviders.exceptions.DispatchException
      outOfTime() {
    return new software.amazon.cryptography.materialproviders.exceptions.DispatchException(
        "out of time", ApiCallTimeoutException.create(1000), Service.KMS, KEY);
  }

  private static software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException
      notFound() {
    return new software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException(
        "gone", null, Service.KMS, KEY);
  }

  // The AWS SDK's default retry rules: a 503 answer is retryable, so it decides over an access
  // denial; a call whose whole time ran out is not.
  @Test
  void aServerErrorIsRetryableAndACallThatRanOutOfTimeIsNot() {
    ServiceException unavailable =
        decryptFailing(
            ServiceException.class,
            new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
                "denied", aws("AccessDeniedException", 400, "r1"), Service.KMS, KEY),
            mplService("KMSInternalException", 503, "r2"));
    assertEquals(Optional.of(RetryKind.SERVER), unavailable.retryKind());
    assertEquals(Optional.empty(), unavailable.requestId());
    NoResponseException timedOut =
        decryptFailing(
            NoResponseException.class,
            new software.amazon.cryptography.materialproviders.exceptions.DispatchException(
                "out of time", ApiCallTimeoutException.create(1000), Service.KMS, KEY));
    assertFalse(timedOut.retryable());
  }

  // A caller's keyring can let the AWS SDK exception through; it has that answer's kind.
  @Test
  void anAwsSdkExceptionACallersKeyringLetThroughHasItsAnswersKind() {
    AwsServiceException denied = aws("AccessDeniedException", 400, "raw");
    AccessDeniedException thrown =
        decryptFailing(
            AccessDeniedException.class,
            new software.amazon.cryptography.materialproviders.exceptions
                .NoMatchingDataKeyException("for another key"),
            denied);
    assertSame(denied, thrown.failures().get(1).getCause());
    // The data key for another key has no error code, so the attempts don't share one.
    assertEquals(Optional.of("AccessDeniedException"), thrown.failures().get(1).errorCode());
    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // A DB-ESDK exception among the attempts is the attempt itself, and decides with its own kind.
  @Test
  void aDbEsdkExceptionAmongTheAttemptsIsTheAttemptItself() {
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException own =
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException
            .builder()
            .message("mine")
            .build();
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException thrown =
        decryptFailing(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException
                .class,
            own);
    assertSame(own, thrown.failures().get(0));
  }

  // Nested attempts are listed in place, and each attempt is converted with its own details.
  @Test
  void failuresListsNestedAttemptsInOrderWithTheirOwnDetails() {
    software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException denied =
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
            "denied", aws("AccessDeniedException", 400, "inner"), Service.KMS, KEY);
    AccessDeniedException thrown =
        decryptFailing(
            AccessDeniedException.class,
            new software.amazon.cryptography.materialproviders.exceptions
                .NoMatchingDataKeyException("first"),
            attempts(
                new software.amazon.cryptography.materialproviders.exceptions
                    .NoMatchingDataKeyException("second"),
                denied),
            new software.amazon.cryptography.materialproviders.exceptions.CryptographicException(
                "third"));
    List<String> messages = new ArrayList<>();
    for (DynamoDbEncryptionException attempt : thrown.failures()) {
      messages.add(attempt.getMessage());
    }
    // An MPL exception's message carries its service, resource, error code and request ID.
    assertEquals(
        Arrays.asList(
            "first",
            "second",
            "denied (AWS KMS, KMS key "
                + KEY.keyId()
                + ", AccessDeniedException, Request ID: inner)",
            "third"),
        messages);
    DynamoDbEncryptionException attempt = thrown.failures().get(2);
    assertEquals(Optional.of("inner"), attempt.requestId());
    assertEquals(
        Optional.of(software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
        attempt.service());
    assertTrue(attempt.failures().isEmpty());
    assertThrowsExactly(UnsupportedOperationException.class, () -> thrown.failures().clear());
  }

  private static List<ErrorKind> kinds(DynamoDbEncryptionException thrown) {
    List<ErrorKind> kinds = new ArrayList<>();
    for (DynamoDbEncryptionException attempt : thrown.failures()) {
      kinds.add(attempt.kind());
    }
    return kinds;
  }

  private static <T extends DynamoDbEncryptionException> T decryptFailing(
      Class<T> kind, Throwable... failures) {
    Map<String, AttributeValue> encrypted = encryptor(WRITER).encryptItem(ITEM).encryptedItem();
    return assertThrowsExactly(
        kind, () -> encryptor(failingDecrypt(attempts(failures))).decryptItem(encrypted));
  }

  private static software.amazon.cryptography.materialproviders.exceptions
          .NoMatchingDataKeyException
      attempts(Throwable... failures) {
    return new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
        "all attempts failed", Arrays.asList(failures));
  }

  private static software.amazon.cryptography.materialproviders.exceptions.ServiceException
      mplService(String errorCode, int statusCode, String requestId) {
    return new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
        "KMS failed", aws(errorCode, statusCode, requestId), Service.KMS, KEY);
  }

  private static AwsServiceException aws(String errorCode, int statusCode, String requestId) {
    return AwsServiceException.builder()
        .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).build())
        .statusCode(statusCode)
        .requestId(requestId)
        .build();
  }

  private static Keyring rawAes(String namespace, byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    return RawAesKeyring.builder()
        .keyNamespace(namespace)
        .keyName("key")
        .wrappingKey(key)
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(SCHEMA)
        .keyring(keyring)
        .build();
  }

  private static DynamoDbItemEncryptor encryptor(CryptographicMaterialsManager cmm) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(SCHEMA)
        .cmm(cmm)
        .build();
  }

  // Encrypts with the writer's keyring; decrypt throws the given failure, as a keyring would
  // through the default materials manager.
  private static CryptographicMaterialsManager failingDecrypt(RuntimeException failure) {
    CryptographicMaterialsManager writer = DefaultCryptographicMaterialsManager.create(WRITER);
    return new CryptographicMaterialsManager() {
      @Override
      public GetEncryptionMaterialsResponse getEncryptionMaterials(
          GetEncryptionMaterialsRequest request) {
        return writer.getEncryptionMaterials(request);
      }

      @Override
      public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
        throw failure;
      }
    };
  }
}
