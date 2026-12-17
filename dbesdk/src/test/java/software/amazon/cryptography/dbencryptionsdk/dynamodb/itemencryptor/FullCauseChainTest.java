// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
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
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.DecryptResponse;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.exceptions.StructuredEncryptionException;

/**
 * Each library sets the exception it caught as the cause, as the AWS SDK for Java v2 does, so a
 * DB-ESDK exception's cause chain goes through the StructuredEncryption and MPL exceptions down to
 * where the failure started. Each failure is a real one: an AWS KMS keyring whose KMS client fails,
 * or a raw AES keyring.
 */
class FullCauseChainTest {

  private static final String KEY_ARN = "arn:aws:kms:us-west-2:111122223333:key/k";
  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder()
          .partitionKeyName("pk")
          .signOnly("signed")
          .encryptAndSign("secret")
          .build();
  private static final Map<String, AttributeValue> ITEM =
      TestMaps.mapOf(
          "pk", AttributeValue.fromS("key"),
          "signed", AttributeValue.fromS("visible"),
          "secret", AttributeValue.fromS("hidden"));

  @Test
  void anAwsAnswerOnEncryptIsAtTheBottomOfEachKindsChain() {
    assertEncryptChain(AccessDeniedException.class, kmsAnswer("AccessDeniedException", 400));
    assertEncryptChain(ThrottlingException.class, kmsAnswer("ThrottlingException", 400));
    assertEncryptChain(ResourceNotFoundException.class, kmsAnswer("NotFoundException", 400));
    assertEncryptChain(ServiceException.class, kmsAnswer("KMSInternalException", 500));
  }

  @Test
  void aCallKmsNeverAnsweredIsAtTheBottomWithItsOwnCause() {
    IOException reset = new IOException("connection reset");
    SdkClientException noAnswer =
        SdkClientException.builder().message("connection reset").cause(reset).build();
    NoResponseException thrown = assertEncryptChain(NoResponseException.class, noAnswer);
    assertSame(reset, thrown.findCause(IOException.class).get());
    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // On encrypt: DB-ESDK X -> StructuredEncryption X -> MPL X -> the AWS SDK exception and its own
  // causes, each the cause of the one before, with no suppressed exceptions on the way. The MPL
  // calls a call with no answer DispatchException.
  private static <T extends DynamoDbEncryptionException> T assertEncryptChain(
      Class<T> kind, SdkException answer) {
    DynamoDbItemEncryptor encryptor = encryptor(kmsKeyring(answer, null));
    T thrown = assertThrowsExactly(kind, () -> encryptor.encryptItem(ITEM), answer.toString());
    String name = kind.getSimpleName();
    List<Throwable> chain = chain(thrown);
    assertEquals(chain(answer), chain.subList(3, chain.size()), chain.toString());
    assertInstanceOf(StructuredEncryptionException.class, chain.get(1));
    assertEquals(name, chain.get(1).getClass().getSimpleName());
    assertInstanceOf(MaterialProvidersException.class, chain.get(2));
    assertEquals(
        kind == NoResponseException.class ? "DispatchException" : name,
        chain.get(2).getClass().getSimpleName());
    for (Throwable level : chain.subList(0, 3)) {
      assertEquals(0, level.getSuppressed().length, level.toString());
    }
    assertFindsEachLevel(thrown, chain);
    if (answer instanceof KmsException) {
      assertEquals(
          Optional.of(((KmsException) answer).awsErrorDetails().errorCode()), thrown.errorCode());
      assertEquals(Optional.of(((KmsException) answer).requestId()), thrown.requestId());
    }
    return thrown;
  }

  // KMS denies the Decrypt call of a single KMS keyring. The MPL keyring reports its
  // one attempt in a NoMatchingDataKeyException whose cause is that attempt.
  @Test
  void aKmsDenialOnDecryptIsAtTheBottomOfTheChain() {
    KmsException denied = kmsAnswer("AccessDeniedException", 400);
    Map<String, AttributeValue> encrypted =
        encryptor(kmsKeyring(null, null)).encryptItem(ITEM).encryptedItem();
    AccessDeniedException thrown =
        assertThrowsExactly(
            AccessDeniedException.class,
            () -> encryptor(kmsKeyring(null, denied)).decryptItem(encrypted));
    List<Throwable> chain = chain(thrown);
    assertEquals(
        Arrays.asList(
            AccessDeniedException.class,
            software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException
                .class,
            software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException
                .class,
            software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException.class,
            KmsException.class),
        classes(chain));
    assertSame(denied, chain.get(4));
    assertFindsEachLevel(thrown, chain);
    assertEquals(Optional.of("AccessDeniedException"), thrown.errorCode());
    assertEquals(Optional.of(denied.requestId()), thrown.requestId());
    // The one attempt is in failures() too, with the MPL attempt as its cause.
    assertEquals(1, thrown.failures().size());
    assertSame(chain.get(3), thrown.failures().get(0).getCause());
  }

  // A multi keyring on encrypt wraps its child's failure in its own MPL exception, so the AWS SDK
  // exception is one level further down; errorCode() and requestId() still reach it.
  @Test
  void aMultiKeyringsChildFailureOnEncryptIsAtTheBottomOfTheChain() {
    KmsException denied = kmsAnswer("AccessDeniedException", 400);
    Keyring multi =
        MultiKeyring.builder()
            .generator(rawAes("writer"))
            .childKeyrings(Collections.singletonList(kmsKeyring(denied, null)))
            .build();
    InvalidMaterialsException thrown =
        assertThrowsExactly(
            InvalidMaterialsException.class, () -> encryptor(multi).encryptItem(ITEM));
    List<Throwable> chain = chain(thrown);
    assertEquals(
        Arrays.asList(
            InvalidMaterialsException.class,
            software.amazon.cryptography.structuredencryption.exceptions.InvalidMaterialsException
                .class,
            software.amazon.cryptography.materialproviders.exceptions.InvalidMaterialsException
                .class,
            software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException.class,
            KmsException.class),
        classes(chain));
    assertFindsEachLevel(thrown, chain);
    assertEquals(Optional.of("AccessDeniedException"), thrown.errorCode());
    assertEquals(Optional.of(denied.requestId()), thrown.requestId());
  }

  // The printed trace names every level and reaches the frame where the AWS SDK exception was made.
  @Test
  void aPrintedStackTraceReachesTheBottomExceptionsOwnFrames() {
    KmsException denied = kmsAnswer("AccessDeniedException", 400);
    AccessDeniedException thrown =
        assertThrowsExactly(
            AccessDeniedException.class,
            () -> encryptor(kmsKeyring(denied, null)).encryptItem(ITEM));
    String trace = printed(thrown);
    String bottom = "Caused by: " + KmsException.class.getName();
    String[] causedBy = {
      "Caused by: "
          + software.amazon.cryptography.structuredencryption.exceptions.AccessDeniedException.class
              .getName(),
      "Caused by: "
          + software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException.class
              .getName(),
      bottom,
    };
    int at = 0;
    for (String line : causedBy) {
      int next = trace.indexOf(line, at);
      assertTrue(next > at, line + " after position " + at + " in\n" + trace);
      at = next;
    }
    // kmsAnswer made the KMS exception, and no exception above it was made there, so this frame
    // is printed only if the bottom exception's own frames are.
    assertTrue(trace.indexOf(FullCauseChainTest.class.getName() + ".kmsAnswer(", at) > at, trace);
  }

  @Test
  void aPrintedDecryptFailureReachesTheKmsExceptionsOwnFrames() {
    KmsException denied = kmsAnswer("AccessDeniedException", 400);
    Map<String, AttributeValue> encrypted =
        encryptor(kmsKeyring(null, null)).encryptItem(ITEM).encryptedItem();
    AccessDeniedException thrown =
        assertThrowsExactly(
            AccessDeniedException.class,
            () -> encryptor(kmsKeyring(null, denied)).decryptItem(encrypted));
    String trace = printed(thrown);
    int attempt =
        trace.indexOf(
            "Caused by: "
                + software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException
                    .class
                    .getName());
    assertTrue(attempt > 0, trace);
    int bottom = trace.indexOf("Caused by: " + KmsException.class.getName(), attempt);
    assertTrue(bottom > attempt, trace);
    assertTrue(
        trace.indexOf(FullCauseChainTest.class.getName() + ".kmsAnswer(", bottom) > bottom, trace);
  }

  // A data key for another key: nothing outside the libraries failed, so the chain ends at the
  // MPL's exception for the one attempt, which has no cause.
  @Test
  void aDataKeyForAnotherKeyEndsAtTheMplAttempt() {
    Map<String, AttributeValue> encrypted =
        encryptor(rawAes("writer")).encryptItem(ITEM).encryptedItem();
    NoMatchingDataKeyException thrown =
        assertThrowsExactly(
            NoMatchingDataKeyException.class,
            () -> encryptor(rawAes("reader")).decryptItem(encrypted));
    List<Throwable> chain = chain(thrown);
    assertEquals(4, chain.size(), chain.toString());
    assertInstanceOf(StructuredEncryptionException.class, chain.get(1));
    assertInstanceOf(
        software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException.class,
        chain.get(2));
    assertInstanceOf(
        software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException.class,
        chain.get(3));
    assertFindsEachLevel(thrown, chain);
  }

  // A data key under the item's key name that the reader's key fails to decrypt: the JCE exception
  // AES-GCM threw is at the bottom of the chain, below the MPL attempt.
  @Test
  void aWrongKeyUnderTheItemsKeyNameHasTheJceExceptionAtTheBottom() {
    Map<String, AttributeValue> encrypted =
        encryptor(rawAes("writer")).encryptItem(ITEM).encryptedItem();
    byte[] otherKey = new byte[32];
    Arrays.fill(otherKey, (byte) 2);
    Keyring reader =
        RawAesKeyring.builder()
            .keyNamespace("writer")
            .keyName("key")
            .wrappingKey(otherKey)
            .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
            .build();
    VerificationFailedException thrown =
        assertThrowsExactly(
            VerificationFailedException.class, () -> encryptor(reader).decryptItem(encrypted));
    List<Throwable> chain = chain(thrown);
    assertInstanceOf(AEADBadTagException.class, chain.get(chain.size() - 1), chain.toString());
    assertInstanceOf(
        software.amazon.cryptography.materialproviders.exceptions.CryptographicException.class,
        chain.get(chain.size() - 2));
    assertFindsEachLevel(thrown, chain);
  }

  // Failures StructuredEncryption detects itself: its exception is the cause, and has none.
  @Test
  void aChangedOrTruncatedItemEndsAtStructuredEncryption() {
    DynamoDbItemEncryptor encryptor = encryptor(rawAes("writer"));
    Map<String, AttributeValue> changed =
        new HashMap<>(encryptor.encryptItem(ITEM).encryptedItem());
    changed.put("signed", AttributeValue.fromS("changed"));
    VerificationFailedException verification =
        assertThrowsExactly(
            VerificationFailedException.class, () -> encryptor.decryptItem(changed));
    Map<String, AttributeValue> truncated =
        new HashMap<>(encryptor.encryptItem(ITEM).encryptedItem());
    byte[] header = truncated.get("aws_dbe_head").b().asByteArray();
    truncated.put(
        "aws_dbe_head", AttributeValue.fromB(SdkBytes.fromByteArray(Arrays.copyOf(header, 10))));
    MalformedHeaderOrFooterException malformed =
        assertThrowsExactly(
            MalformedHeaderOrFooterException.class, () -> encryptor.decryptItem(truncated));
    for (DynamoDbEncryptionException thrown :
        new DynamoDbEncryptionException[] {verification, malformed}) {
      assertInstanceOf(StructuredEncryptionException.class, thrown.getCause(), thrown.toString());
      assertNull(thrown.getCause().getCause(), thrown.toString());
    }
  }

  // A DB-ESDK exception a custom materials manager throws reaches the caller unchanged.
  @Test
  void aDbEsdkExceptionFromACustomComponentPassesThroughUnchanged() {
    ThrottlingException own = ThrottlingException.builder().message("slow down").build();
    CryptographicMaterialsManager throwing =
        new CryptographicMaterialsManager() {
          @Override
          public GetEncryptionMaterialsResponse getEncryptionMaterials(
              GetEncryptionMaterialsRequest request) {
            throw own;
          }

          @Override
          public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
            throw own;
          }
        };
    DynamoDbItemEncryptor encryptor =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(SCHEMA)
            .cmm(throwing)
            .build();
    Map<String, AttributeValue> encrypted =
        encryptor(rawAes("writer")).encryptItem(ITEM).encryptedItem();
    assertSame(
        own, assertThrowsExactly(ThrottlingException.class, () -> encryptor.encryptItem(ITEM)));
    assertSame(
        own,
        assertThrowsExactly(ThrottlingException.class, () -> encryptor.decryptItem(encrypted)));
  }

  // As SdkException.Builder.cause does, the builder stores the cause it is given, whichever
  // library's exception it is.
  @Test
  void aBuildersCauseIsStoredAsGiven() {
    Throwable[] causes = {
      new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
          "mpl", kmsAnswer("AccessDeniedException", 400)),
      software.amazon.cryptography.structuredencryption.exceptions.AccessDeniedException.builder()
          .message("se")
          .build(),
      ThrottlingException.builder().message("db-esdk").build(),
      kmsAnswer("AccessDeniedException", 400),
    };
    for (Throwable cause : causes) {
      AccessDeniedException built =
          AccessDeniedException.builder().message("m").cause(cause).build();
      assertSame(cause, built.getCause(), cause.toString());
      assertEquals(0, built.getSuppressed().length, cause.toString());
    }
  }

  private static String printed(Throwable thrown) {
    StringWriter written = new StringWriter();
    thrown.printStackTrace(new PrintWriter(written));
    return written.toString();
  }

  // findCause returns the first level of a class, so a class that appears twice is found at its
  // first level.
  private static void assertFindsEachLevel(
      DynamoDbEncryptionException thrown, List<Throwable> chain) {
    List<Throwable> levels = chain.subList(1, chain.size());
    for (Throwable level : levels) {
      Throwable first =
          levels.stream().filter(other -> other.getClass() == level.getClass()).findFirst().get();
      assertSame(first, thrown.findCause(level.getClass()).get(), level.toString());
    }
  }

  private static List<Throwable> chain(Throwable top) {
    List<Throwable> chain = new ArrayList<>();
    for (Throwable level = top; level != null; level = level.getCause()) {
      chain.add(level);
    }
    return chain;
  }

  private static List<Class<?>> classes(List<Throwable> chain) {
    List<Class<?>> classes = new ArrayList<>();
    for (Throwable level : chain) {
      classes.add(level.getClass());
    }
    return classes;
  }

  private static KmsException kmsAnswer(String errorCode, int statusCode) {
    return (KmsException)
        KmsException.builder()
            .awsErrorDetails(
                AwsErrorDetails.builder().errorCode(errorCode).errorMessage(errorCode).build())
            .statusCode(statusCode)
            .requestId("request-" + errorCode)
            .build();
  }

  // An AWS KMS keyring whose client fails GenerateDataKey with onEncrypt, when given, and Decrypt
  // with onDecrypt, when given; otherwise it answers with a fixed data key.
  private static Keyring kmsKeyring(SdkException onEncrypt, SdkException onDecrypt) {
    SdkBytes plaintext = SdkBytes.fromByteArray(new byte[32]);
    SdkBytes ciphertext = SdkBytes.fromByteArray(new byte[] {1, 2, 3});
    KmsClient client =
        new KmsClient() {
          @Override
          public GenerateDataKeyResponse generateDataKey(GenerateDataKeyRequest request) {
            if (onEncrypt != null) {
              throw onEncrypt;
            }
            return GenerateDataKeyResponse.builder()
                .keyId(KEY_ARN)
                .plaintext(plaintext)
                .ciphertextBlob(ciphertext)
                .build();
          }

          @Override
          public DecryptResponse decrypt(DecryptRequest request) {
            if (onDecrypt != null) {
              throw onDecrypt;
            }
            return DecryptResponse.builder().keyId(KEY_ARN).plaintext(plaintext).build();
          }

          @Override
          public String serviceName() {
            return "kms";
          }

          @Override
          public void close() {}
        };
    return AwsKmsKeyring.builder().kmsKeyId(KEY_ARN).kmsClient(client).build();
  }

  private static Keyring rawAes(String namespace) {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 1);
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
}
