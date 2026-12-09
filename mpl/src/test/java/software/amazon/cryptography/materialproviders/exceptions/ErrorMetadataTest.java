// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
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

// service(), resource(), awsErrorCode() and requestId() at the throw sites that set them.
class ErrorMetadataTest {

  private static final String REGION = "us-west-2";
  private static final String TABLE = "KeyStoreTable";

  private final FakeAws aws = FakeAws.start();
  private final String kmsKey = aws.kms().createSymmetricKey(REGION);
  private final DynamoDbKeyStore store = DynamoDbKeyStore
    .builder()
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
    return OnEncryptRequest.builder().materials(EncryptionMaterials.builder(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF).build()).build();
  }

  @Test
  void kmsKeyringNamesItsKeyAndCopiesTheAwsAnswer() {
    AwsKmsKeyring keyring = AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    aws.kms().fail("GenerateDataKey", null, ServiceError.accessDenied("denied"));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(Service.KMS, denied.service());
    assertEquals(KmsKeyResource.of(kmsKey), denied.resource());
    assertEquals(REGION, ((KmsKeyResource) denied.resource()).region());
    assertEquals("AccessDeniedException", denied.awsErrorCode());
    assertEquals(((AwsServiceException) denied.getCause()).requestId(), denied.requestId());
    assertTrue(denied.requestId().matches("0{8}-0{4}-0{4}-0{4}-[0-9]{12}"), denied.requestId());
  }

  // An answer that fails the keyring's checks has no AWS error code, which tells it apart from an AWS error.
  @Test
  void invalidKmsAnswerHasServiceAndKeyButNoErrorCode() {
    AwsKmsKeyring keyring = AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    // A 3-byte plaintext data key, where the suite needs 32.
    aws.kms().editResponses("GenerateDataKey", response -> response.put("Plaintext", "AAAA"));
    ServiceException invalid = assertThrows(ServiceException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(Service.KMS, invalid.service());
    assertEquals(KmsKeyResource.of(kmsKey), invalid.resource());
    assertNull(invalid.awsErrorCode());
    assertNull(invalid.requestId());
  }

  @Test
  void keyStoreNamesItsTableForDynamoDbFailures() {
    store.createKeyStore();
    aws.dynamoDb().fail("GetItem", ServiceError.accessDenied("denied"));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class, () -> store.getActiveBranchKey(b -> b.branchKeyId("any")));
    assertEquals(Service.DYNAMODB, denied.service());
    assertEquals(KeyStoreTableResource.of(TABLE), denied.resource());
    assertEquals("AccessDeniedException", denied.awsErrorCode());
  }

  @Test
  void keyStoreNamesItsKmsKeyForKmsFailures() {
    store.createKeyStore();
    String branchKey = store.createKey().branchKeyId();
    aws.kms().fail("Decrypt", null, ServiceError.of("InvalidCiphertextException", "bad"));
    ServiceException rejected = assertThrows(ServiceException.class, () -> store.getActiveBranchKey(b -> b.branchKeyId(branchKey)));
    assertEquals(Service.KMS, rejected.service());
    assertEquals(KmsKeyResource.of(kmsKey), rejected.resource());
    assertEquals("InvalidCiphertextException", rejected.awsErrorCode());
  }

  // DynamoDB answered with no item, so the branch key is what is missing, and there is no AWS error code.
  @Test
  void missingBranchKeyNamesTheBranchKeyThroughTheHierarchicalKeyring() {
    store.createKeyStore();
    AwsKmsHierarchicalKeyring keyring = AwsKmsHierarchicalKeyring.builder().keyStore(store).branchKeyId("missing").ttl(Duration.ofSeconds(600)).build();
    ResourceNotFoundException missing = assertThrows(ResourceNotFoundException.class, () -> keyring.onEncrypt(encryptRequest()));
    assertEquals(BranchKeyResource.of("missing"), missing.resource());
    assertEquals(Service.DYNAMODB, missing.service());
    assertNull(missing.awsErrorCode());
  }

  @Test
  void multiKeyringNamesTheChildThatFailed() {
    Keyring failing = new FailingKeyring();
    RawAesKeyring generator = RawAesKeyring
      .builder()
      .keyNamespace("ns")
      .keyName("g")
      .wrappingKey(SecretBytes.copyOf(new byte[32]))
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
    MultiKeyring multi = MultiKeyring.builder().generator(generator).childKeyrings(Collections.singletonList(failing)).build();
    InvalidMaterialsException wrapped = assertThrows(InvalidMaterialsException.class, () -> multi.onEncrypt(encryptRequest()));
    assertEquals(KeyringResource.of(FailingKeyring.class.getName()), wrapped.resource());
    assertNull(wrapped.service());
  }

  // A child KMS keyring's failure is the cause of the multi keyring's exception, as the AWS SDK sets a cause, and the
  // child's own cause is the AWS SDK exception, so the chain reaches it. The error code is read from the direct cause
  // only, so the multi keyring's exception has none.
  @Test
  void aWrappedMplExceptionIsTheCause() {
    AwsKmsKeyring child = AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    RawAesKeyring generator = RawAesKeyring
      .builder()
      .keyNamespace("ns")
      .keyName("g")
      .wrappingKey(SecretBytes.copyOf(new byte[32]))
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
    MultiKeyring multi = MultiKeyring.builder().generator(generator).childKeyrings(Collections.singletonList(child)).build();
    aws.kms().fail("Encrypt", null, ServiceError.accessDenied("denied"));
    InvalidMaterialsException wrapped = assertThrows(InvalidMaterialsException.class, () -> multi.onEncrypt(encryptRequest()));
    assertEquals(0, wrapped.getSuppressed().length);
    AccessDeniedException childFailure = (AccessDeniedException) wrapped.getCause();
    assertTrue(childFailure.getCause() instanceof KmsException, String.valueOf(childFailure.getCause()));
    assertEquals("AccessDeniedException", childFailure.awsErrorCode());
    assertNull(wrapped.awsErrorCode());
  }

  @Test
  void aCauseNoEncryptionLibraryCreatedStaysTheCause() {
    IllegalStateException callers = new IllegalStateException("caller");
    ServiceException failure = new ServiceException("m", callers);
    assertSame(callers, failure.getCause());
    assertEquals(0, failure.getSuppressed().length);
  }

  // failures() lists every attempt, each also a suppressed exception, so a printed stack trace shows each one down to
  // where it started. None alone caused the failure, so there is no cause, whatever the number of attempts.
  @Test
  void everyAttemptIsSuppressedAndThereIsNoCause() {
    IncorrectDataKeyException first = new IncorrectDataKeyException("for another key");
    AccessDeniedException second = new AccessDeniedException("denied", new IllegalStateException("below"));
    NoMatchingDataKeyException one = new NoMatchingDataKeyException("none", Collections.singletonList(second));
    assertNull(one.getCause());
    assertEquals(Collections.singletonList(second), Arrays.asList(one.getSuppressed()));
    assertEquals(Collections.singletonList(second), one.failures());
    NoMatchingDataKeyException several = new NoMatchingDataKeyException("none", Arrays.asList(first, second));
    assertNull(several.getCause());
    assertEquals(Arrays.asList(first, second), Arrays.asList(several.getSuppressed()));
    assertEquals(Arrays.asList(first, second), several.failures());
  }

  @Test
  void kmsKeyringDecryptFailureNamesItsKey() {
    AwsKmsKeyring keyring = AwsKmsKeyring.builder().kmsKeyId(kmsKey).kmsClient(aws.kmsClient("native", REGION)).build();
    List<EncryptedDataKey> edks = keyring.onEncrypt(encryptRequest()).materials().encryptedDataKeys();
    aws.kms().fail("Decrypt", null, ServiceError.accessDenied("denied"));
    NoMatchingDataKeyException none = assertThrows(
      NoMatchingDataKeyException.class,
      () ->
        keyring.onDecrypt(
          OnDecryptRequest
            .builder()
            .materials(DecryptionMaterials.builder(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF).build())
            .encryptedDataKeys(edks)
            .build()
        )
    );
    AccessDeniedException denied = (AccessDeniedException) none.failures().get(0);
    assertEquals(Service.KMS, denied.service());
    assertEquals(KmsKeyResource.of(kmsKey), denied.resource());
    // The aggregate has no single service or resource of its own.
    assertNull(none.resource());
  }

  @Test
  void keyStoreCreateKeyNamesItsKmsKeyAndItsTable() {
    store.createKeyStore();
    aws.kms().fail("GenerateDataKeyWithoutPlaintext", null, ServiceError.throttling("slow"));
    ThrottlingException throttled = assertThrows(ThrottlingException.class, store::createKey);
    assertEquals(Service.KMS, throttled.service());
    assertEquals(KmsKeyResource.of(kmsKey), throttled.resource());
    aws.kms().clearFailures();
    aws.dynamoDb().fail("TransactWriteItems", ServiceError.accessDenied("denied"));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class, store::createKey);
    assertEquals(Service.DYNAMODB, denied.service());
    assertEquals(KeyStoreTableResource.of(TABLE), denied.resource());
  }

  // Only a direct AWS SDK cause supplies the code; the two-argument constructors set nothing.
  @Test
  void metadataComesOnlyFromWhatTheConstructorIsGiven() {
    AwsServiceException aws = KmsException
      .builder()
      .requestId("r")
      .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build())
      .build();
    ServiceException direct = new ServiceException("m", aws);
    assertEquals("AccessDeniedException", direct.awsErrorCode());
    assertEquals("r", direct.requestId());
    assertNull(direct.service());
    assertNull(direct.resource());
    ServiceException nested = new ServiceException("m", new IllegalStateException(aws));
    assertNull(nested.awsErrorCode());
    assertNull(nested.requestId());
    assertNull(new ServiceException("m", KmsException.builder().build()).awsErrorCode());
  }

  @Test
  void kmsKeyResourceRegionComesOnlyFromAnArn() {
    assertEquals("eu-west-1", KmsKeyResource.of("arn:aws:kms:eu-west-1:111122223333:alias/a").region());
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
