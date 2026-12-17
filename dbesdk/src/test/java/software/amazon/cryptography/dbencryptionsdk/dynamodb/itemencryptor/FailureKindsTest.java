// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.RetryableException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.BranchKeyResource;
import software.amazon.cryptography.materialproviders.exceptions.EncryptionContextMismatchException;
import software.amazon.cryptography.materialproviders.exceptions.KeyStoreTableResource;
import software.amazon.cryptography.materialproviders.exceptions.KeyringResource;
import software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * Every failure the error-handling examples show for the item encryptor reaches the caller as one
 * DB-ESDK exception kind, never a StructuredEncryption or Material Providers Library class, with
 * the decrypt-materials failures classified by what the keyring attempts reported.
 */
class FailureKindsTest {

  private static final String DBESDK_EXCEPTIONS =
      "software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions";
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
  private static final KmsKeyResource KEY =
      KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k");
  // The DB-ESDK reports the MPL's resource in its own type.
  private static final software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions
          .KmsKeyResource
      DB_ESDK_KEY =
          software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
              KEY.keyId());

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

  private static final Keyring WRITER = rawAes("writer", (byte) 1);

  private static Map<String, AttributeValue> encrypted() {
    return encryptor(WRITER).encryptItem(ITEM).encryptedItem();
  }

  // The failure is exactly the expected DB-ESDK kind, and nothing below the DB-ESDK reached the
  // caller in its place.
  private static <T extends DynamoDbEncryptionException> T assertKind(
      Class<T> expected, Executable operation) {
    try {
      operation.execute();
    } catch (Throwable thrown) {
      assertEquals(DBESDK_EXCEPTIONS, thrown.getClass().getPackage().getName(), thrown.toString());
      assertSame(expected, thrown.getClass(), thrown.toString());
      return expected.cast(thrown);
    }
    return fail("no exception");
  }

  // NoMatchingDataKeyExample: the reader's keyring is for another key.
  @Test
  void aKeyringForAnotherKeyIsNoMatchingDataKey() {
    Map<String, AttributeValue> item = encrypted();
    NoMatchingDataKeyException thrown =
        assertKind(
            NoMatchingDataKeyException.class,
            () -> encryptor(rawAes("reader", (byte) 2)).decryptItem(item));
    assertFalse(thrown.retryable());
    // NoMatchingDataKeyExample: the item's one data key is the writer's raw keyring's.
    assertEquals(1, thrown.encryptedDataKeys().size());
    assertEquals("writer", thrown.encryptedDataKeys().get(0).keyProviderId());
    assertEquals(Optional.empty(), thrown.encryptedDataKeys().get(0).keyProviderInfo());
  }

  // A header whose data keys can't be described still gives the decrypt failure, with no
  // descriptions: a hierarchical keyring's data key too short to hold a branch key version.
  @Test
  void anUndescribableHeaderKeepsTheNoMatchingDataKeyFailure() {
    Map<String, AttributeValue> item = new java.util.HashMap<>(encrypted());
    byte[] header = item.get("aws_dbe_head").b().asByteArray();
    software.amazon.cryptography.structuredencryption.wire.PartialHeader parsed =
        software.amazon.cryptography.structuredencryption.wire.Header.deserialize(header);
    software.amazon.cryptography.structuredencryption.wire.PartialHeader withShortHierarchyKey =
        new software.amazon.cryptography.structuredencryption.wire.PartialHeader(
            parsed.version(),
            parsed.flavor(),
            parsed.messageId(),
            parsed.legend(),
            parsed.encryptionContext(),
            Collections.singletonList(
                new software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey(
                    "aws-kms-hierarchy".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    "branch".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    new byte[10])));
    byte[] partial =
        software.amazon.cryptography.structuredencryption.wire.Header.serialize(
            withShortHierarchyKey);
    item.put(
        "aws_dbe_head",
        AttributeValue.fromB(SdkBytes.fromByteArray(Arrays.copyOf(partial, partial.length + 32))));

    NoMatchingDataKeyException thrown =
        assertKind(
            NoMatchingDataKeyException.class,
            () -> encryptor(rawAes("reader", (byte) 2)).decryptItem(item));
    assertEquals(Collections.emptyList(), thrown.encryptedDataKeys());
  }

  // NoMatchingDataKeyExample: a multi keyring whose generator is for another key and whose child
  // has the right name but the wrong bytes. The failed decryption wins.
  @Test
  void aWrongKeyNextToAnotherKeyIsVerificationFailed() {
    Map<String, AttributeValue> item = encrypted();
    Keyring multi =
        MultiKeyring.builder()
            .generator(rawAes("reader", (byte) 2))
            .childKeyrings(rawAes("writer", (byte) 3))
            .build();
    assertKind(VerificationFailedException.class, () -> encryptor(multi).decryptItem(item));
  }

  // TamperedItemExample: a changed signed attribute, a changed encrypted attribute, a changed
  // partition key, and a truncated header. The unchanged item decrypts.
  @Test
  void aChangedItemIsVerificationFailedAndATruncatedHeaderIsMalformed() {
    Map<String, AttributeValue> item = encrypted();
    DynamoDbItemEncryptor reader = encryptor(WRITER);
    assertEquals(ITEM, reader.decryptItem(item).plaintextItem());
    for (String name : Arrays.asList("signed", "pk")) {
      Map<String, AttributeValue> changed = new HashMap<>(item);
      changed.put(name, AttributeValue.fromS("changed"));
      assertKind(VerificationFailedException.class, () -> reader.decryptItem(changed));
    }
    Map<String, AttributeValue> changedSecret = new HashMap<>(item);
    byte[] secret = item.get("secret").b().asByteArray();
    secret[secret.length - 1] ^= 1;
    changedSecret.put("secret", AttributeValue.fromB(SdkBytes.fromByteArray(secret)));
    assertKind(VerificationFailedException.class, () -> reader.decryptItem(changedSecret));

    Map<String, AttributeValue> truncated = new HashMap<>(item);
    byte[] header = item.get("aws_dbe_head").b().asByteArray();
    truncated.put(
        "aws_dbe_head",
        AttributeValue.fromB(SdkBytes.fromByteArray(Arrays.copyOf(header, header.length / 2))));
    MalformedHeaderOrFooterException malformed =
        assertKind(MalformedHeaderOrFooterException.class, () -> reader.decryptItem(truncated));
    // StructuredEncryption found this itself, with no MPL failure that could make it retryable.
    assertEquals(Optional.empty(), malformed.retryKind());
  }

  // MissingEncryptionAttributesExample: a plaintext item, read with plaintext reads forbidden.
  @Test
  void aPlaintextItemIsMissingEncryptionAttributes() {
    assertKind(
        MissingEncryptionAttributesException.class, () -> encryptor(WRITER).decryptItem(ITEM));
  }

  // When the attempts are AWS failures and data keys for other keys, the DB-ESDK reports a service
  // failure with only the details every attempt shares.
  @Test
  void awsFailuresAreAServiceFailureWithOnlySharedDetails() {
    Map<String, AttributeValue> item = encrypted();
    software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException mpl =
        attempts(
            anotherKey(),
            awsFailure("InvalidCiphertextException"),
            awsFailure("KMSInternalException"));
    ServiceException thrown =
        assertKind(ServiceException.class, () -> encryptor(failingDecrypt(mpl)).decryptItem(item));
    // The cause is the StructuredEncryption exception, whose cause is the MPL exception holding
    // every attempt; the deciding attempt's AWS SDK exception is that attempt's cause.
    assertEquals(
        software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException
            .class,
        thrown.getCause().getClass());
    assertSame(mpl, thrown.getCause().getCause());
    assertEquals(0, thrown.getSuppressed().length);
    assertSame(
        ((software.amazon.cryptography.materialproviders.exceptions.ServiceException)
                mpl.failures().get(1))
            .getCause(),
        thrown.failures().get(1).findCause(AwsServiceException.class).get());
    assertEquals(Optional.of(DB_ESDK_KEY), thrown.failures().get(1).resource());
    assertEquals(
        Optional.of("request-InvalidCiphertextException"), thrown.failures().get(1).requestId());
    // The data key for another key names no service or key, and the attempts' answers differ, so
    // the thrown exception has none of these details.
    assertEquals(Optional.empty(), thrown.service());
    assertEquals(Optional.empty(), thrown.resource());
    assertEquals(Optional.empty(), thrown.errorCode());
    assertEquals(Optional.empty(), thrown.requestId());
  }

  // A caller's keyring can let the AWS SDK exception through as its attempt; it is then the
  // cause of that attempt's entry in failures().
  @Test
  void aRawAwsSdkAttemptIsTheCauseOfItsAttempt() {
    Map<String, AttributeValue> item = encrypted();
    AwsServiceException raw = aws("KMSInternalException", "request-raw");
    ServiceException thrown =
        assertKind(
            ServiceException.class,
            () -> encryptor(failingDecrypt(attempts(anotherKey(), raw))).decryptItem(item));
    assertSame(raw, thrown.failures().get(1).getCause());
    assertEquals(Optional.of("request-raw"), thrown.failures().get(1).requestId());
  }

  // A retryable attempt decides, even nested and after an access denial, which the order alone
  // would
  // put first.
  @Test
  void theFirstRetryableAttemptDecides() {
    Map<String, AttributeValue> item = encrypted();
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow down", aws("ThrottlingException"), Service.KMS, KEY);
    ThrottlingException thrown =
        assertKind(
            ThrottlingException.class,
            () ->
                encryptor(
                        failingDecrypt(
                            attempts(
                                new software.amazon.cryptography.materialproviders.exceptions
                                    .AccessDeniedException(
                                    "denied", aws("AccessDeniedException"), Service.KMS, KEY),
                                new software.amazon.cryptography.materialproviders.exceptions
                                    .CryptographicException("Tag mismatch"),
                                attempts(throttled))))
                    .decryptItem(item));
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.THROTTLING),
        thrown.retryKind());
    // StructuredEncryption's exception, with every attempt under it, is the cause; the nested
    // throttled attempt is the third entry of failures(), with the MPL exception as its cause.
    assertEquals(
        software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException
            .class,
        thrown.getCause().getClass());
    assertSame(throttled, thrown.failures().get(2).getCause());
  }

  // A throttled materials manager keeps its kind, and a mismatched encryption context is a
  // verification failure: the DB-ESDK has no mismatch kind.
  @Test
  void otherMaterialsManagerFailuresKeepTheirKind() {
    Map<String, AttributeValue> item = encrypted();
    ThrottlingException throttled =
        assertKind(
            ThrottlingException.class,
            () ->
                encryptor(
                        failingDecrypt(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .ThrottlingException(
                                "slow down", aws("ThrottlingException"), Service.KMS, KEY)))
                    .decryptItem(item));
    assertTrue(throttled.retryable());
    assertEquals(
        Optional.of(software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
        throttled.service());
    assertEquals(Optional.of(DB_ESDK_KEY), throttled.resource());
    assertEquals(Optional.of("ThrottlingException"), throttled.errorCode());
    assertEquals(Optional.of("request-1"), throttled.requestId());
    assertKind(
        VerificationFailedException.class,
        () ->
            encryptor(failingDecrypt(new EncryptionContextMismatchException("differs")))
                .decryptItem(item));
    assertKind(
        SecurityProviderException.class,
        () ->
            encryptor(
                    failingEncrypt(
                        new software.amazon.cryptography.materialproviders.exceptions
                            .CryptographicException(
                            "no EC", new java.security.NoSuchAlgorithmException("no EC"))))
                .encryptItem(ITEM));
  }

  // A hierarchical keyring whose branch key the key store doesn't have reports a DynamoDB
  // resource failure with no AWS error behind it: that kind, not a service failure.
  @Test
  void aMissingBranchKeyIsResourceNotFound() {
    Map<String, AttributeValue> item = encrypted();
    BranchKeyResource branchKey = BranchKeyResource.of("branch-key");
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException
        thrown =
            assertKind(
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions
                    .ResourceNotFoundException.class,
                () ->
                    encryptor(
                            failingDecrypt(
                                attempts(
                                    anotherKey(),
                                    new software.amazon.cryptography.materialproviders.exceptions
                                        .ResourceNotFoundException(
                                        "no branch key", null, Service.DYNAMODB, branchKey))))
                        .decryptItem(item));
    DynamoDbEncryptionException missing = thrown.failures().get(1);
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource.of(
                "branch-key")),
        missing.resource());
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.DYNAMODB),
        missing.service());
    // The data key for another key names no branch key, so the thrown exception names none.
    assertEquals(Optional.empty(), thrown.resource());
    // No AWS answer: FailureHandler tells the caller to create the branch key.
    assertEquals(Optional.empty(), thrown.errorCode());
  }

  // A key store read that never reached AWS (no credentials, no answer) is the kind the MPL gave
  // it, not a service failure.
  @Test
  void clientSideAwsFailuresKeepTheirKind() {
    Map<String, AttributeValue> item = encrypted();
    KeyStoreTableResource table = KeyStoreTableResource.of("key-store");
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException
        noCredentials =
            assertKind(
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException
                    .class,
                () ->
                    encryptor(
                            failingDecrypt(
                                attempts(
                                    new software.amazon.cryptography.materialproviders.exceptions
                                        .ValidationException(
                                        "no credentials",
                                        SdkClientException.create("Unable to load credentials"),
                                        Service.DYNAMODB,
                                        table))))
                        .decryptItem(item));
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyStoreTableResource
                .of("key-store")),
        noCredentials.resource());
    SdkClientException timedOut = SdkClientException.create("timed out");
    NoResponseException noAnswer =
        assertKind(
            NoResponseException.class,
            () ->
                encryptor(
                        failingDecrypt(
                            attempts(
                                new software.amazon.cryptography.materialproviders.exceptions
                                    .DispatchException(
                                    "no answer", timedOut, Service.DYNAMODB, table))))
                    .decryptItem(item));
    // The attempt is in failures(), with the AWS SDK exception at the bottom of its chain.
    assertSame(timedOut, noAnswer.failures().get(0).findCause(SdkClientException.class).get());
  }

  // A caller's keyring that fails with its own exception: alone, it decides, and the caller gets a
  // CustomComponentException; next to a data key for another key, the priority order puts the data
  // key first, and the caller's exception is a failed attempt.
  @Test
  void aCallersKeyringFailureIsAFailedAttempt() {
    Map<String, AttributeValue> item = encrypted();
    IllegalStateException callersOwn = new IllegalStateException("keyring bug");
    CustomComponentException alone =
        assertKind(
            CustomComponentException.class,
            () -> encryptor(failingDecrypt(attempts(callersOwn))).decryptItem(item));
    assertSame(callersOwn, alone.getCause());
    assertSame(callersOwn, alone.failures().get(0).getCause());
    NoMatchingDataKeyException thrown =
        assertKind(
            NoMatchingDataKeyException.class,
            () -> encryptor(failingDecrypt(attempts(anotherKey(), callersOwn))).decryptItem(item));
    assertEquals(2, thrown.failures().size());
    assertSame(callersOwn, thrown.failures().get(1).getCause());
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind.CUSTOM_COMPONENT,
        thrown.failures().get(1).kind());
  }

  // The raw keyrings report an encrypted data key for another key as a NoMatchingDataKeyException
  // with no failures, a NO_MATCHING_DATA_KEY attempt, which the priority order puts ahead of a kind
  // it doesn't list, such as a malformed encrypted data key (VALIDATION). A provider that can't run
  // AES-GCM, an MPL cryptographic failure with the JCA exception as the cause, keeps its own kind,
  // after an AWS failure.
  @Test
  void aDataKeyForAnotherKeyIsNoMatchAndAProviderFailureKeepsItsKind() {
    Map<String, AttributeValue> item = encrypted();
    assertKind(
        NoMatchingDataKeyException.class,
        () ->
            encryptor(
                    failingDecrypt(
                        attempts(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .NoMatchingDataKeyException("for another key"))))
                .decryptItem(item));
    assertKind(
        NoMatchingDataKeyException.class,
        () ->
            encryptor(
                    failingDecrypt(
                        attempts(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .ValidationException("Insufficient data to decrypt."),
                            new software.amazon.cryptography.materialproviders.exceptions
                                .NoMatchingDataKeyException("for another key"))))
                .decryptItem(item));
    assertKind(
        SecurityProviderException.class,
        () ->
            encryptor(
                    failingDecrypt(
                        attempts(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .CryptographicException(
                                "no GCM", new java.security.NoSuchAlgorithmException("no GCM")))))
                .decryptItem(item));
    assertKind(
        ServiceException.class,
        () ->
            encryptor(
                    failingDecrypt(
                        attempts(
                            awsFailure("KMSInternalException"),
                            new software.amazon.cryptography.materialproviders.exceptions
                                .CryptographicException(
                                "no GCM", new java.security.NoSuchAlgorithmException("no GCM")))))
                .decryptItem(item));
  }

  // ManipulationUtils and FailureHandler compare service() and test resource() with the DB-ESDK's
  // own types; each MPL resource arrives as its DB-ESDK counterpart with the same name.
  @Test
  void serviceAndResourceArriveInTheDbEsdksOwnTypes() {
    assertAll(
        () ->
            assertConverted(
                KEY,
                DB_ESDK_KEY,
                Service.KMS,
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
        () ->
            assertConverted(
                BranchKeyResource.of("bk"),
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource
                    .of("bk"),
                Service.DYNAMODB,
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.DYNAMODB),
        () ->
            assertConverted(
                KeyStoreTableResource.of("ks"),
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions
                    .KeyStoreTableResource.of("ks"),
                Service.DYNAMODB,
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.DYNAMODB),
        () ->
            assertConverted(
                KeyringResource.of("mine"),
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource.of(
                    "mine"),
                Service.KMS,
                software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS));
  }

  private static void assertConverted(
      software.amazon.cryptography.materialproviders.exceptions.Resource mplResource,
      software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Resource expectedResource,
      Service mplService,
      software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service expectedService) {
    ServiceException thrown =
        assertKind(
            ServiceException.class,
            () ->
                encryptor(
                        failingEncrypt(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .ServiceException(
                                "failed", aws("KMSInternalException"), mplService, mplResource)))
                    .encryptItem(ITEM));
    assertEquals(Optional.of(expectedResource), thrown.resource(), mplResource.toString());
    assertEquals(Optional.of(expectedService), thrown.service(), mplResource.toString());
  }

  // FailureHandler prints a KMS key's Region, which only an ARN carries.
  @Test
  void aKmsKeyResourceKeepsTheKeyIdAndTakesTheRegionFromAnArn() {
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource arn =
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
            "arn:aws:kms:us-west-2:111122223333:key/k");
    assertEquals("arn:aws:kms:us-west-2:111122223333:key/k", arn.keyId());
    assertEquals("us-west-2", arn.region());
    software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource alias =
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
            "alias/k");
    assertEquals("alias/k", alias.keyId());
    assertNull(alias.region());
    assertNull(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
                "arn:aws:kms::111122223333:key/k")
            .region());
    assertNull(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
                "arn:aws:kms")
            .region());
  }

  @Test
  void retryKindSaysWhyARetryMightSucceed() {
    KeyStoreTableResource table = KeyStoreTableResource.of("key-store");
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.THROTTLING,
        retryKindOf(
            new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
                "slow down", aws("ThrottlingException"), Service.KMS, KEY)));
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.TRANSIENT,
        retryKindOf(
            new software.amazon.cryptography.materialproviders.exceptions.DispatchException(
                "no answer",
                SdkClientException.create("reset", new java.io.IOException("reset")),
                Service.DYNAMODB,
                table)));
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.SERVER,
        retryKindOf(
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "failed", new RetryableAwsError(503), Service.KMS, KEY)));
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.TRANSIENT,
        retryKindOf(
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "failed", RetryableException.create("reset"), Service.KMS, KEY)));
    // An AWS answer the SDK marks retryable and throttling, behind an MPL kind that isn't.
    assertEquals(
        software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.THROTTLING,
        retryKindOf(
            new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
                "failed", new RetryableAwsError(429), Service.KMS, KEY)));
    // A failed decrypt-materials call takes the kind of the attempt that made it retryable, here a
    // keyring that throttled with no AWS call behind it, after an AWS answer that isn't retryable.
    Map<String, AttributeValue> item = encrypted();
    ThrottlingException nested =
        assertKind(
            ThrottlingException.class,
            () ->
                encryptor(
                        failingDecrypt(
                            attempts(
                                anotherKey(),
                                awsFailure("KMSInternalException"),
                                attempts(
                                    new software.amazon.cryptography.materialproviders.exceptions
                                        .ThrottlingException("slow down")))))
                    .decryptItem(item));
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.THROTTLING),
        nested.retryKind());
    // A caller's keyring that wraps a retryable AWS SDK exception in its own is not a retryable
    // attempt, so the throttled attempt decides, with its retry kind.
    ThrottlingException wrapped =
        assertKind(
            ThrottlingException.class,
            () ->
                encryptor(
                        failingDecrypt(
                            attempts(
                                new IllegalStateException(
                                    "my keyring", RetryableException.create("reset")),
                                awsFailure("KMSInternalException"),
                                new software.amazon.cryptography.materialproviders.exceptions
                                    .ThrottlingException("slow down"))))
                    .decryptItem(item));
    assertEquals(
        Optional.of(
            software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind.THROTTLING),
        wrapped.retryKind());
  }

  @Test
  void aFailureThatIsNotRetryableHasNoRetryKind() {
    ServiceException answered =
        assertKind(
            ServiceException.class,
            () ->
                encryptor(
                        failingEncrypt(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .ServiceException(
                                "failed", aws("KMSInternalException"), Service.KMS, KEY)))
                    .encryptItem(ITEM));
    assertFalse(answered.retryable());
    assertEquals(Optional.empty(), answered.retryKind());
    // An interrupted call is never retryable, because a retry would lose the cancellation.
    NoResponseException interrupted =
        assertKind(
            NoResponseException.class,
            () ->
                encryptor(
                        failingEncrypt(
                            new software.amazon.cryptography.materialproviders.exceptions
                                .DispatchException(
                                "interrupted", new InterruptedException(), Service.KMS, KEY)))
                    .encryptItem(ITEM));
    assertFalse(interrupted.retryable());
    assertEquals(Optional.empty(), interrupted.retryKind());
  }

  private static software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind
      retryKindOf(RuntimeException mplFailure) {
    try {
      encryptor(failingEncrypt(mplFailure)).encryptItem(ITEM);
    } catch (DynamoDbEncryptionException thrown) {
      assertTrue(thrown.retryable(), thrown.toString());
      return thrown.retryKind().get();
    }
    return fail("no exception");
  }

  // An AWS answer whose SDK exception marks itself retryable, as an SDK service subclass can.
  private static final class RetryableAwsError extends AwsServiceException {

    private static final long serialVersionUID = 1L;

    RetryableAwsError(int statusCode) {
      super(AwsServiceException.builder().statusCode(statusCode));
    }

    @Override
    public boolean retryable() {
      return true;
    }
  }

  private static AwsServiceException aws(String errorCode) {
    return aws(errorCode, "request-1");
  }

  private static AwsServiceException aws(String errorCode, String requestId) {
    return AwsServiceException.builder()
        .awsErrorDetails(AwsErrorDetails.builder().errorCode(errorCode).build())
        .requestId(requestId)
        .build();
  }

  private static software.amazon.cryptography.materialproviders.exceptions.ServiceException
      awsFailure(String errorCode) {
    return new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
        "KMS failed", aws(errorCode, "request-" + errorCode), Service.KMS, KEY);
  }

  private static software.amazon.cryptography.materialproviders.exceptions
          .NoMatchingDataKeyException
      anotherKey() {
    return new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
        "for another key", Collections.emptyList());
  }

  private static software.amazon.cryptography.materialproviders.exceptions
          .NoMatchingDataKeyException
      attempts(Throwable... failures) {
    return new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
        "all attempts failed", Arrays.asList(failures));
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

  private static CryptographicMaterialsManager failingEncrypt(RuntimeException failure) {
    CryptographicMaterialsManager writer = DefaultCryptographicMaterialsManager.create(WRITER);
    return new CryptographicMaterialsManager() {
      @Override
      public GetEncryptionMaterialsResponse getEncryptionMaterials(
          GetEncryptionMaterialsRequest request) {
        throw failure;
      }

      @Override
      public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
        return writer.decryptMaterials(request);
      }
    };
  }
}
