// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.cryptography.materialproviders.DecryptionMaterials;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;
import software.amazon.cryptography.materialproviders.EncryptionMaterials;
import software.amazon.cryptography.materialproviders.EsdkAlgorithmSuite;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.SecretBytes;
import software.amazon.cryptography.materialproviders.fakeaws.FakeAws;
import software.amazon.cryptography.materialproviders.fakeaws.ServiceError;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

// service(), resource(), errorCode() and requestId() at the throw sites that set them.
class ErrorMetadataTest {

  private static final String REGION = "us-west-2";
  private static final String TABLE = "KeyStoreTable";

  private final FakeAws aws = FakeAws.start();
  private final String kmsKey = aws.kms().createSymmetricKey(REGION);
  private final DynamoDbKeyStore store =
      DynamoDbKeyStore.builder()
          .ddbTableName(TABLE)
          .logicalKeyStoreName("logical")
          .kmsConfiguration(KmsConfiguration.kmsKeyArn(kmsKey))
          .kmsClient(aws.kmsClient("native", REGION))
          .ddbClient(aws.dynamoDbClient("native", REGION))
          .build();

  @AfterEach
  void close() {
    aws.close();
  }

  private static OnEncryptRequest encryptRequest() {
    return OnEncryptRequest.builder()
        .materials(
            EncryptionMaterials.builder(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .build())
        .build();
  }

  @Test
  void kmsKeyringNamesItsKeyAndCopiesTheAwsAnswer() {
    AwsKmsKeyring keyring =
        AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    aws.kms().fail("GenerateDataKey", null, ServiceError.accessDenied("denied"));
    AccessDeniedException denied =
        assertThrows(AccessDeniedException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(Optional.of(Service.KMS), denied.service());
    assertEquals(Optional.of(KmsKeyResource.of(kmsKey)), denied.resource());
    assertEquals(REGION, ((KmsKeyResource) denied.resource().get()).region());
    assertEquals(Optional.of("AccessDeniedException"), denied.errorCode());
    assertEquals(
        Optional.of(((AwsServiceException) denied.getCause()).requestId()), denied.requestId());
    assertTrue(
        denied.requestId().get().matches("0{8}-0{4}-0{4}-0{4}-[0-9]{12}"),
        denied.requestId().get());
  }

  // An answer that fails the keyring's checks has no AWS error code, which tells it apart from an
  // AWS error.
  @Test
  void invalidKmsAnswerHasServiceAndKeyButNoErrorCode() {
    AwsKmsKeyring keyring =
        AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    // A 3-byte plaintext data key, where the suite needs 32.
    aws.kms().editResponses("GenerateDataKey", response -> response.put("Plaintext", "AAAA"));
    ServiceException invalid =
        assertThrows(ServiceException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(Optional.of(Service.KMS), invalid.service());
    assertEquals(Optional.of(KmsKeyResource.of(kmsKey)), invalid.resource());
    assertFalse(invalid.errorCode().isPresent());
    assertFalse(invalid.requestId().isPresent());
  }

  @Test
  void keyStoreNamesItsTableForDynamoDbFailures() {
    store.createKeyStore();
    aws.dynamoDb().fail("GetItem", ServiceError.accessDenied("denied"));
    AccessDeniedException denied =
        assertThrows(
            AccessDeniedException.class, () -> store.getActiveBranchKey(b -> b.branchKeyId("any")));
    assertEquals(Optional.of(Service.DYNAMODB), denied.service());
    assertEquals(Optional.of(KeyStoreTableResource.of(TABLE)), denied.resource());
    assertEquals(Optional.of("AccessDeniedException"), denied.errorCode());
  }

  @Test
  void keyStoreNamesItsKmsKeyForKmsFailures() {
    store.createKeyStore();
    String branchKey = store.createKey().branchKeyId();
    aws.kms().fail("Decrypt", null, ServiceError.of("InvalidCiphertextException", "bad"));
    ServiceException rejected =
        assertThrows(
            ServiceException.class, () -> store.getActiveBranchKey(b -> b.branchKeyId(branchKey)));
    assertEquals(Optional.of(Service.KMS), rejected.service());
    assertEquals(Optional.of(KmsKeyResource.of(kmsKey)), rejected.resource());
    assertEquals(Optional.of("InvalidCiphertextException"), rejected.errorCode());
  }

  // DynamoDB answered with no item, so the branch key is what is missing, and there is no AWS error
  // code.
  @Test
  void missingBranchKeyNamesTheBranchKeyThroughTheHierarchicalKeyring() {
    store.createKeyStore();
    AwsKmsHierarchicalKeyring keyring =
        AwsKmsHierarchicalKeyring.builder()
            .keyStore(store)
            .branchKeyId("missing")
            .ttl(Duration.ofSeconds(600))
            .build();
    ResourceNotFoundException missing =
        assertThrows(ResourceNotFoundException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(Optional.of(BranchKeyResource.of("missing")), missing.resource());
    assertEquals(Optional.of(Service.DYNAMODB), missing.service());
    assertFalse(missing.errorCode().isPresent());
  }

  @Test
  void multiKeyringNamesTheChildThatFailed() {
    Keyring failing = new FailingKeyring();
    RawAesKeyring generator =
        RawAesKeyring.builder()
            .keyNamespace("ns")
            .keyName("g")
            .wrappingKey(SecretBytes.copyOf(new byte[32]))
            .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
            .build();
    MultiKeyring multi =
        MultiKeyring.builder()
            .generator(generator)
            .childKeyrings(Collections.singletonList(failing))
            .build();
    InvalidMaterialsException wrapped =
        assertThrows(InvalidMaterialsException.class, () -> multi.onEncrypt(encryptRequest()));
    assertEquals(
        Optional.of(KeyringResource.of(FailingKeyring.class.getName())), wrapped.resource());
    assertFalse(wrapped.service().isPresent());
  }

  // A child KMS keyring's failure is the cause of the multi keyring's exception, as the AWS SDK
  // sets a cause, and the
  // child's own cause is the AWS SDK exception, so the chain reaches it. The error code is read
  // from the first AWS SDK
  // exception in the chain, so the multi keyring's exception has the child's.
  @Test
  void aWrappedMplExceptionIsTheCause() {
    AwsKmsKeyring child =
        AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    RawAesKeyring generator =
        RawAesKeyring.builder()
            .keyNamespace("ns")
            .keyName("g")
            .wrappingKey(SecretBytes.copyOf(new byte[32]))
            .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
            .build();
    MultiKeyring multi =
        MultiKeyring.builder()
            .generator(generator)
            .childKeyrings(Collections.singletonList(child))
            .build();
    aws.kms().fail("Encrypt", null, ServiceError.accessDenied("denied"));
    InvalidMaterialsException wrapped =
        assertThrows(InvalidMaterialsException.class, () -> multi.onEncrypt(encryptRequest()));
    assertEquals(0, wrapped.getSuppressed().length);
    AccessDeniedException childFailure = (AccessDeniedException) wrapped.getCause();
    assertTrue(
        childFailure.getCause() instanceof KmsException, String.valueOf(childFailure.getCause()));
    assertEquals(Optional.of("AccessDeniedException"), childFailure.errorCode());
    assertEquals(Optional.of("AccessDeniedException"), wrapped.errorCode());
  }

  @Test
  void aCauseNoEncryptionLibraryCreatedStaysTheCause() {
    IllegalStateException callers = new IllegalStateException("caller");
    ServiceException failure = new ServiceException("m", callers);
    assertSame(callers, failure.getCause());
    assertEquals(0, failure.getSuppressed().length);
  }

  // failures() lists every attempt. A single attempt is the cause, so the cause chain reaches where
  // it started; several
  // are suppressed exceptions, because none alone caused the failure.
  @Test
  void theOnlyAttemptIsTheCauseAndSeveralAreSuppressed() {
    NoMatchingDataKeyException first = new NoMatchingDataKeyException("for another key");
    AccessDeniedException second =
        new AccessDeniedException("denied", new IllegalStateException("below"));
    NoMatchingDataKeyException one =
        new NoMatchingDataKeyException("none", Collections.singletonList(second));
    assertSame(second, one.getCause());
    assertEquals(0, one.getSuppressed().length);
    assertEquals(Collections.singletonList(second), one.failures());
    NoMatchingDataKeyException several =
        new NoMatchingDataKeyException("none", Arrays.asList(first, second));
    assertNull(several.getCause());
    assertEquals(Arrays.asList(first, second), Arrays.asList(several.getSuppressed()));
    assertEquals(Arrays.asList(first, second), several.failures());
    // A sole failure next to another cause is suppressed, so the chain still reaches it.
    IllegalStateException other = new IllegalStateException("other");
    NoMatchingDataKeyException withCause =
        NoMatchingDataKeyException.builder()
            .message("none")
            .cause(other)
            .failures(Collections.singletonList(second))
            .build();
    assertSame(other, withCause.getCause());
    assertEquals(Collections.singletonList(second), Arrays.asList(withCause.getSuppressed()));
    // Building leaves the builder as it was: a reused builder doesn't keep an earlier sole failure
    // as its cause.
    NoMatchingDataKeyException.Builder reused =
        NoMatchingDataKeyException.builder()
            .message("none")
            .failures(Collections.singletonList(first));
    assertSame(first, reused.build().getCause());
    assertNull(reused.failures(Arrays.asList(first, second)).build().getCause());
  }

  @Test
  void kmsKeyringDecryptFailureNamesItsKey() {
    AwsKmsKeyring keyring =
        AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    List<EncryptedDataKey> edks =
        keyring.onEncrypt(encryptRequest()).materials().encryptedDataKeys();
    aws.kms().fail("Decrypt", null, ServiceError.accessDenied("denied"));
    NoMatchingDataKeyException none =
        assertThrows(
            NoMatchingDataKeyException.class,
            () ->
                keyring.onDecrypt(
                    OnDecryptRequest.builder()
                        .materials(
                            DecryptionMaterials.builder(
                                    EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                                .build())
                        .encryptedDataKeys(edks)
                        .build()));
    AccessDeniedException denied = (AccessDeniedException) none.failures().get(0);
    assertEquals(Optional.of(Service.KMS), denied.service());
    assertEquals(Optional.of(KmsKeyResource.of(kmsKey)), denied.resource());
    // The aggregate has no single service or resource of its own.
    assertFalse(none.resource().isPresent());
  }

  @Test
  void keyStoreCreateKeyNamesItsKmsKeyAndItsTable() {
    store.createKeyStore();
    aws.kms().fail("GenerateDataKeyWithoutPlaintext", null, ServiceError.throttling("slow"));
    ThrottlingException throttled = assertThrows(ThrottlingException.class, store::createKey);
    assertEquals(Optional.of(Service.KMS), throttled.service());
    assertEquals(Optional.of(KmsKeyResource.of(kmsKey)), throttled.resource());
    aws.kms().clearFailures();
    aws.dynamoDb().fail("TransactWriteItems", ServiceError.accessDenied("denied"));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class, store::createKey);
    assertEquals(Optional.of(Service.DYNAMODB), denied.service());
    assertEquals(Optional.of(KeyStoreTableResource.of(TABLE)), denied.resource());
  }

  // The first AWS SDK service exception in the cause chain supplies the code, however deep; the
  // two-argument
  // constructors set no service or resource.
  @Test
  void metadataComesFromTheConstructorAndTheCauseChain() {
    AwsServiceException aws =
        KmsException.builder()
            .requestId("r")
            .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build())
            .build();
    ServiceException direct = new ServiceException("m", aws);
    assertEquals(Optional.of("AccessDeniedException"), direct.errorCode());
    assertEquals(Optional.of("r"), direct.requestId());
    assertFalse(direct.service().isPresent());
    assertFalse(direct.resource().isPresent());
    ServiceException nested = new ServiceException("m", new IllegalStateException(aws));
    assertEquals(Optional.of("AccessDeniedException"), nested.errorCode());
    assertEquals(Optional.of("r"), nested.requestId());
    assertFalse(new ServiceException("m", KmsException.builder().build()).errorCode().isPresent());
  }

  @Test
  void kmsKeyResourceRegionComesOnlyFromAnArn() {
    assertEquals(
        "eu-west-1", KmsKeyResource.of("arn:aws:kms:eu-west-1:111122223333:alias/a").region());
    assertNull(KmsKeyResource.of("alias/a").region());
    assertNull(KmsKeyResource.of("00000000-0000-4000-8000-000000000000").region());
    assertNull(KmsKeyResource.of("arn:aws:kms").region());
    assertNull(KmsKeyResource.of("arn:aws:kms::111122223333:key/k").region());
  }

  private static final class FailingKeyring implements Keyring {

    @Override
    public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
      throw new IllegalStateException("child failed");
    }

    @Override
    public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
      throw new IllegalStateException("child failed");
    }
  }
}
