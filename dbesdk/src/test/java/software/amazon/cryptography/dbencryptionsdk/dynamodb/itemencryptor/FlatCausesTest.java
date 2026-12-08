// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * A DB-ESDK exception's cause is the exception no encryption library created (here the AWS SDK
 * exception KMS answered with), or none; the StructuredEncryption exception is suppressed, with
 * the MPL's suppressed under it, so a printed stack trace has no "Caused by" through the libraries.
 * Each failure is a real one: an AWS KMS keyring whose KMS client fails, or a raw AES keyring.
 */
class FlatCausesTest {

  private static final String KEY_ARN = "arn:aws:kms:us-west-2:111122223333:key/k";
  private static final ItemEncryptionSchema SCHEMA = ItemEncryptionSchema
    .builder()
    .partitionKeyName("pk")
    .signOnly("signed")
    .encryptAndSign("secret")
    .build();
  private static final Map<String, AttributeValue> ITEM = Map.of(
    "pk", AttributeValue.fromS("key"),
    "signed", AttributeValue.fromS("visible"),
    "secret", AttributeValue.fromS("hidden")
  );

  @Test
  void anAwsAnswerOnEncryptIsTheCauseOfEachKind() {
    assertFlat(AccessDeniedException.class, kmsAnswer("AccessDeniedException", 400));
    assertFlat(ThrottlingException.class, kmsAnswer("ThrottlingException", 400));
    assertFlat(ResourceNotFoundException.class, kmsAnswer("NotFoundException", 400));
    assertFlat(ServiceException.class, kmsAnswer("KMSInternalException", 500));
  }

  @Test
  void aCallKmsNeverAnsweredIsTheCause() {
    SdkClientException noAnswer = SdkClientException
      .builder()
      .message("connection reset")
      .cause(new IOException("connection reset"))
      .build();
    NoResponseException thrown = assertFlat(NoResponseException.class, noAnswer);
    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // The kind's AWS exception is the cause, StructuredEncryption's exception of the same name is
  // suppressed, and the MPL's is suppressed under that with the same cause.
  private static <T extends DynamoDbEncryptionException> T assertFlat(Class<T> kind, SdkException answer) {
    DynamoDbItemEncryptor encryptor = encryptor(kmsKeyring(answer));
    T thrown = assertThrowsExactly(kind, () -> encryptor.encryptItem(ITEM), answer.toString());
    assertSame(answer, thrown.getCause(), kind.getSimpleName());
    StructuredEncryptionException structuredEncryption = (StructuredEncryptionException) onlySuppressed(thrown);
    assertEquals(kind.getSimpleName(), structuredEncryption.getClass().getSimpleName());
    assertSame(answer, structuredEncryption.getCause());
    MaterialProvidersException mpl = (MaterialProvidersException) onlySuppressed(structuredEncryption);
    assertEquals(kind.getSimpleName(), mpl.getClass().getSimpleName());
    assertSame(answer, mpl.getCause());
    assertNoCausedByThroughTheLibraries(thrown);
    if (answer instanceof KmsException) {
      assertEquals(Optional.of(((KmsException) answer).awsErrorDetails().errorCode()), thrown.errorCode());
    }
    return thrown;
  }

  // An encrypted data key for another key: nothing outside the libraries failed, so there is no
  // cause; StructuredEncryption's exception is suppressed, with the MPL's under it.
  @Test
  void aDataKeyForAnotherKeyHasNoCause() {
    Map<String, AttributeValue> encrypted = encryptor(rawAes("writer")).encryptItem(ITEM).encryptedItem();
    NoMatchingDataKeyException thrown = assertThrowsExactly(
      NoMatchingDataKeyException.class,
      () -> encryptor(rawAes("reader")).decryptItem(encrypted)
    );
    assertNull(thrown.getCause());
    Throwable structuredEncryption = onlySuppressed(thrown);
    assertInstanceOf(StructuredEncryptionException.class, structuredEncryption);
    assertNull(structuredEncryption.getCause());
    assertInstanceOf(MaterialProvidersException.class, onlySuppressed(structuredEncryption));
    assertNoCausedByThroughTheLibraries(thrown);
  }

  // A data key under the item's key name that the reader's key fails to decrypt: the JCE
  // exception AES-GCM threw is the cause.
  @Test
  void aWrongKeyUnderTheItemsKeyNameHasTheJceExceptionAsItsCause() {
    Map<String, AttributeValue> encrypted = encryptor(rawAes("writer", (byte) 1)).encryptItem(ITEM).encryptedItem();
    VerificationFailedException thrown = assertThrowsExactly(
      VerificationFailedException.class,
      () -> encryptor(rawAes("writer", (byte) 2)).decryptItem(encrypted)
    );
    assertInstanceOf(AEADBadTagException.class, thrown.getCause());
    // The cause is the one the failed MPL attempt holds, under StructuredEncryption's exception.
    Throwable structuredEncryption = onlySuppressed(thrown);
    assertInstanceOf(StructuredEncryptionException.class, structuredEncryption);
    MaterialProvidersException attempt = (MaterialProvidersException) onlySuppressed(onlySuppressed(structuredEncryption));
    assertSame(attempt.getCause(), thrown.getCause());
    assertNoCausedByThroughTheLibraries(thrown);
  }

  // Failures StructuredEncryption detects itself: no cause, its exception suppressed.
  @Test
  void aChangedOrTruncatedItemHasNoCause() {
    DynamoDbItemEncryptor encryptor = encryptor(rawAes("writer"));
    Map<String, AttributeValue> changed = new HashMap<>(encryptor.encryptItem(ITEM).encryptedItem());
    changed.put("signed", AttributeValue.fromS("changed"));
    VerificationFailedException verification = assertThrowsExactly(
      VerificationFailedException.class,
      () -> encryptor.decryptItem(changed)
    );
    Map<String, AttributeValue> truncated = new HashMap<>(encryptor.encryptItem(ITEM).encryptedItem());
    byte[] header = truncated.get("aws_dbe_head").b().asByteArray();
    truncated.put("aws_dbe_head", AttributeValue.fromB(SdkBytes.fromByteArray(Arrays.copyOf(header, 10))));
    MalformedHeaderOrFooterException malformed = assertThrowsExactly(
      MalformedHeaderOrFooterException.class,
      () -> encryptor.decryptItem(truncated)
    );
    for (DynamoDbEncryptionException thrown : new DynamoDbEncryptionException[] { verification, malformed }) {
      assertNull(thrown.getCause(), thrown.toString());
      assertInstanceOf(StructuredEncryptionException.class, onlySuppressed(thrown));
      assertNoCausedByThroughTheLibraries(thrown);
    }
  }

  private static Throwable onlySuppressed(Throwable thrown) {
    assertEquals(1, thrown.getSuppressed().length, thrown.toString());
    return thrown.getSuppressed()[0];
  }

  // A "Caused by" line naming an encryption library's exception would mean a nested chain.
  private static void assertNoCausedByThroughTheLibraries(Throwable thrown) {
    StringWriter trace = new StringWriter();
    thrown.printStackTrace(new PrintWriter(trace));
    for (String line : trace.toString().split("\n")) {
      assertFalse(line.trim().startsWith("Caused by: software.amazon.cryptography."), "nested library cause: " + line);
    }
  }

  private static KmsException kmsAnswer(String errorCode, int statusCode) {
    return (KmsException) KmsException
      .builder()
      .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).errorMessage(errorCode).build())
      .statusCode(statusCode)
      .requestId("request-" + errorCode)
      .build();
  }

  // An AWS KMS keyring whose client fails every GenerateDataKey call with the given exception.
  private static Keyring kmsKeyring(SdkException failure) {
    KmsClient failing = new KmsClient() {
      @Override
      public GenerateDataKeyResponse generateDataKey(GenerateDataKeyRequest request) {
        throw failure;
      }

      @Override
      public String serviceName() {
        return "kms";
      }

      @Override
      public void close() {}
    };
    return AwsKmsKeyring.builder().kmsKeyId(KEY_ARN).kmsClient(failing).build();
  }

  private static Keyring rawAes(String namespace) {
    return rawAes(namespace, (byte) 1);
  }

  private static Keyring rawAes(String namespace, byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    return RawAesKeyring
      .builder()
      .keyNamespace(namespace)
      .keyName("key")
      .wrappingKey(key)
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA).keyring(keyring).build();
  }
}
