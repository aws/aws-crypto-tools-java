// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestStrings;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

class DynamoDbItemEncryptorTest {

  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder()
          .partitionKeyName("pk")
          .encryptAndSign("secret")
          .signOnly("signed")
          .doNothingPrefix(":")
          .build();

  private static Keyring keyring() {
    return RawAesKeyring.builder()
        .keyNamespace("ns")
        .keyName("name")
        .wrappingKey(new byte[32])
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static DynamoDbItemEncryptor encryptor(PlaintextOverride override) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(SCHEMA)
        .keyring(keyring())
        .algorithmSuite(DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384)
        .plaintextOverride(override)
        .build();
  }

  private static final Map<String, AttributeValue> ITEM =
      TestMaps.mapOf(
          "pk", AttributeValue.fromS("key"),
          "secret", AttributeValue.fromS("hidden"),
          "signed", AttributeValue.fromS("visible"),
          ":free", AttributeValue.fromS("unsigned"));

  // The schema's actions reach the encrypted item: the ENCRYPT_AND_SIGN value becomes a 0xFFFF
  // binary that stores the original S type id 0x0001 (ddb-attribute-serialization.md), SIGN_ONLY
  // and prefixed DO_NOTHING values pass through, and the header and footer are added.
  @Test
  void schemaActionsShapeTheEncryptedItem() {
    Map<String, AttributeValue> encrypted =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .encryptItem(ITEM)
            .encryptedItem();

    byte[] secret = encrypted.get("secret").b().asByteArray();
    assertArrayEquals(new byte[] {0x00, 0x01}, new byte[] {secret[0], secret[1]});
    assertEquals(2 + "hidden".getBytes(StandardCharsets.UTF_8).length + 16, secret.length);
    assertEquals("visible", encrypted.get("signed").s());
    assertEquals("unsigned", encrypted.get(":free").s());
    assertNotNull(encrypted.get("aws_dbe_head").b());
    assertNotNull(encrypted.get("aws_dbe_foot").b());

    Map<String, AttributeValue> decrypted =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .decryptItem(encrypted)
            .plaintextItem();
    assertEquals(ITEM, decrypted);
  }

  // An attribute named with doNothing(...) is left out of the signature, so changing it after
  // encryption doesn't fail verification. Dafny accepts DO_NOTHING only for allowed-unsigned
  // attributes, so the encryptor must make it one.
  @Test
  void aDoNothingAttributeIsLeftUnsigned() {
    DynamoDbItemEncryptor encryptor =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(ItemEncryptionSchema.builder().partitionKeyName("pk").doNothing("d").build())
            .keyring(keyring())
            .build();
    Map<String, AttributeValue> encrypted =
        new HashMap<>(
            encryptor
                .encryptItem(
                    TestMaps.mapOf(
                        "pk", AttributeValue.fromS("key"), "d", AttributeValue.fromS("v1")))
                .encryptedItem());
    assertEquals("v1", encrypted.get("d").s());
    encrypted.put("d", AttributeValue.fromS("v2"));
    assertEquals("v2", encryptor.decryptItem(encrypted).plaintextItem().get("d").s());
  }

  // A partition key named in doNothing(...) keeps DO_NOTHING, and the item encryptor rejects it:
  // Dafny accepts only SIGN_ONLY or SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT for a key.
  @Test
  void aKeyNamedInDoNothingIsRejected() {
    DynamoDbItemEncryptor.Builder builder =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(ItemEncryptionSchema.builder().partitionKeyName("pk").doNothing("pk").build())
            .keyring(keyring());
    assertThrowsExactly(InvalidConfigurationException.class, builder::build);
  }

  // A tampered SIGN_ONLY value fails verification, so the schema's signOnly list is authenticated.
  // The untampered item decrypts first, so a decrypt that rejects everything can't pass.
  @Test
  void tamperedSignOnlyValueIsRejected() {
    DynamoDbItemEncryptor encryptor =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    Map<String, AttributeValue> encrypted =
        new HashMap<>(encryptor.encryptItem(ITEM).encryptedItem());
    assertEquals(ITEM, encryptor.decryptItem(encrypted).plaintextItem());
    encrypted.put("signed", AttributeValue.fromS("changed"));
    VerificationFailedException failure =
        assertThrowsExactly(
            VerificationFailedException.class, () -> encryptor.decryptItem(encrypted));
    // StructuredEncryption detected it, so its exception is the cause and has none of its own.
    assertEquals(
        software.amazon.cryptography.structuredencryption.exceptions.VerificationFailedException
            .class,
        failure.getCause().getClass());
    assertNull(failure.getCause().getCause());
    assertEquals(failure.getCause().getMessage(), failure.getMessage());
  }

  // An AWS service failure from the caller's materials manager reaches the caller as the DB-ESDK
  // kind with the MPL's details copied, on both encrypt and decrypt. The MPL exception names a KMS
  // key, which wins over the materials manager.
  @Test
  void serviceFailuresKeepTheirDetails() {
    AwsServiceException awsAnswer =
        AwsServiceException.builder()
            .awsErrorDetails(AwsErrorDetails.builder().errorCode("KMSInternalException").build())
            .requestId("request-1")
            .build();
    KmsKeyResource key = KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k");
    software.amazon.cryptography.materialproviders.exceptions.ServiceException mplFailure =
        new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
            "KMS failed", awsAnswer, Service.KMS, key);
    CryptographicMaterialsManager failingCmm =
        new CryptographicMaterialsManager() {
          @Override
          public GetEncryptionMaterialsResponse getEncryptionMaterials(
              GetEncryptionMaterialsRequest request) {
            throw mplFailure;
          }

          @Override
          public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
            throw mplFailure;
          }
        };
    DynamoDbItemEncryptor failing =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(SCHEMA)
            .cmm(failingCmm)
            .build();
    Map<String, AttributeValue> encrypted =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .encryptItem(ITEM)
            .encryptedItem();

    for (ServiceException failure :
        new ServiceException[] {
          assertThrowsExactly(ServiceException.class, () -> failing.encryptItem(ITEM)),
          assertThrowsExactly(ServiceException.class, () -> failing.decryptItem(encrypted)),
        }) {
      // Converted where the DB-ESDK calls the materials manager, so the MPL's exception is the
      // cause.
      assertSame(mplFailure, failure.getCause());
      // The MPL's message with its details, copied.
      assertEquals(
          "KMS failed (AWS KMS, KMS key arn:aws:kms:us-west-2:111122223333:key/k, KMSInternalException, Request ID: request-1)",
          failure.getMessage());
      assertEquals(
          Optional.of(software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service.KMS),
          failure.service());
      assertEquals(
          Optional.of(
              software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource.of(
                  key.keyId())),
          failure.resource());
      assertEquals(Optional.of("KMSInternalException"), failure.errorCode());
      assertEquals(Optional.of("request-1"), failure.requestId());
    }
  }

  // FORCE_PLAINTEXT_WRITE returns the item unchanged, with no header (Dafny EncryptItem).
  @Test
  void forcePlaintextWriteReturnsTheItem() {
    assertEquals(
        ITEM,
        encryptor(PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
            .encryptItem(ITEM)
            .encryptedItem());
  }

  // A plaintext item is rejected unless the policy allows plaintext reads (Dafny DecryptItem).
  @Test
  void plaintextReadDependsOnThePolicy() {
    assertEquals(
        ITEM,
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
            .decryptItem(ITEM)
            .plaintextItem());
    DynamoDbItemEncryptor forbidding =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    MissingEncryptionAttributesException error =
        assertThrowsExactly(
            MissingEncryptionAttributesException.class, () -> forbidding.decryptItem(ITEM));
    assertEquals(
        "Encrypted item missing expected header and footer attributes", error.getMessage());
  }

  // An item with only one of the two encryption attributes, or an aws_dbe_head that is not a
  // non-empty binary, is corrupt rather than unencrypted. Each case starts from an item that
  // decrypts, so a decrypt that rejects everything can't pass.
  @Test
  void aHeaderInTheWrongFormIsMalformed() {
    DynamoDbItemEncryptor encryptor =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    Map<String, AttributeValue> encrypted = encryptor.encryptItem(ITEM).encryptedItem();
    assertEquals(ITEM, encryptor.decryptItem(encrypted).plaintextItem());

    Map<String, AttributeValue> noHeader = new HashMap<>(encrypted);
    noHeader.remove("aws_dbe_head");
    Map<String, AttributeValue> stringHeader = new HashMap<>(encrypted);
    stringHeader.put("aws_dbe_head", AttributeValue.fromS("header"));
    Map<String, AttributeValue> emptyHeader = new HashMap<>(encrypted);
    emptyHeader.put("aws_dbe_head", AttributeValue.fromB(SdkBytes.fromByteArray(new byte[0])));

    assertEquals(
        "Header field, \"aws_dbe_head\", not in item.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class, () -> encryptor.decryptItem(noHeader))
            .getMessage());
    assertEquals(
        "Header field, \"aws_dbe_head\", not binary",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class, () -> encryptor.decryptItem(stringHeader))
            .getMessage());
    assertEquals(
        "Unexpected empty header field.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class, () -> encryptor.decryptItem(emptyHeader))
            .getMessage());
  }

  // The primary key check comes before the plaintext policies, so an item without its key never
  // passes through (Dafny EncryptItem and DecryptItem check it first).
  @Test
  void missingKeyFailsBeforeThePlaintextPolicy() {
    Map<String, AttributeValue> keyless =
        TestMaps.mapOf(
            "signed", AttributeValue.fromS("visible"),
            "secret", AttributeValue.fromS("hidden"));
    DynamoDbItemEncryptor passthrough =
        encryptor(PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ);
    InvalidItemException onEncrypt =
        assertThrowsExactly(InvalidItemException.class, () -> passthrough.encryptItem(keyless));
    InvalidItemException onDecrypt =
        assertThrowsExactly(InvalidItemException.class, () -> passthrough.decryptItem(keyless));
    // Dafny KeyMissingMsg, with the item's names sorted.
    assertEquals(
        "On Encrypt : Partition key 'pk' does not exist in item. "
            + "Item contains these attributes : secret signed.",
        onEncrypt.getMessage());
    assertEquals(
        "On Decrypt : Partition key 'pk' does not exist in item. "
            + "Item contains these attributes : secret signed.",
        onDecrypt.getMessage());
  }

  // Every missing signAndIncludeInEncryptionContext attribute is named, sorted (Dafny
  // ContextMissingMsg), and the check also runs before a FORCE_PLAINTEXT_WRITE passthrough.
  @Test
  void missingContextAttributesAreAllNamed() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .signAndIncludeInEncryptionContext("zeta", "alpha")
            .build();
    DynamoDbItemEncryptor passthrough =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(schema)
            .keyring(keyring())
            .plaintextOverride(PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
            .build();
    InvalidItemException error =
        assertThrowsExactly(
            InvalidItemException.class,
            () ->
                passthrough.encryptItem(
                    Collections.singletonMap("pk", AttributeValue.fromS("key"))));
    assertEquals(
        "These attributes were configured with SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT"
            + " but were not present in item to be encrypted.alpha,zeta",
        error.getMessage());
  }

  // A caller-supplied CMM is used as given: an item encrypted through a CMM over the keyring
  // decrypts through the keyring path, so both paths reach the same materials.
  @Test
  void cmmPathInteroperatesWithKeyringPath() {
    DynamoDbItemEncryptor viaCmm =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(SCHEMA)
            .cmm(DefaultCryptographicMaterialsManager.create(keyring()))
            .build();
    Map<String, AttributeValue> encrypted = viaCmm.encryptItem(ITEM).encryptedItem();
    assertEquals(
        ITEM,
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .decryptItem(encrypted)
            .plaintextItem());
  }

  // Exactly one of keyring and CMM (DynamoDbItemEncryptor/src/Index.dfy DynamoDbItemEncryptor).
  @Test
  void keyringAndCmmAreExclusive() {
    DynamoDbItemEncryptor.Builder both =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(SCHEMA)
            .keyring(keyring())
            .cmm(DefaultCryptographicMaterialsManager.create(keyring()));
    DynamoDbItemEncryptor.Builder neither =
        DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA);
    InvalidConfigurationException bothError =
        assertThrowsExactly(InvalidConfigurationException.class, both::build);
    InvalidConfigurationException neitherError =
        assertThrowsExactly(InvalidConfigurationException.class, neither::build);
    assertEquals("Cannot provide both a keyring and a CMM", bothError.getMessage());
    assertEquals("Must provide either a keyring or a CMM", neitherError.getMessage());
  }

  // signAndIncludeInEncryptionContext without the key flag leaves the keys SIGN_ONLY, which the
  // item encryptor rejects for a version-2 configuration (Index.dfy DynamoDbItemEncryptor).
  @Test
  void contextAttributeNeedsTheKeyFlag() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .signAndIncludeInEncryptionContext("c")
            .build();
    DynamoDbItemEncryptor.Builder builder =
        DynamoDbItemEncryptor.builder().logicalTableName("table").schema(schema).keyring(keyring());
    InvalidConfigurationException error =
        assertThrowsExactly(InvalidConfigurationException.class, builder::build);
    assertEquals(
        "Partition key attribute action MUST be SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT",
        error.getMessage());
  }

  private static AttributeValue nestedMaps(int containers) {
    AttributeValue value = AttributeValue.fromS("leaf");
    for (int i = 0; i < containers; i++) {
      value = AttributeValue.fromM(Collections.singletonMap("n", value));
    }
    return value;
  }

  // DynamoToStruct.dfy allows 32 levels, the leaf included: 31 maps round-trip, 32 are refused as
  // a problem with the item's content, on encrypt and on decrypt.
  @Test
  void anItemNestedPastTheDepthLimitIsAnInvalidItem() {
    DynamoDbItemEncryptor encryptor =
        encryptor(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    Map<String, AttributeValue> atLimit =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "secret", nestedMaps(31));
    Map<String, AttributeValue> overLimit =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "secret", nestedMaps(32));
    Map<String, AttributeValue> stored = encryptor.encryptItem(atLimit).encryptedItem();
    assertEquals(atLimit, encryptor.decryptItem(stored).plaintextItem());
    Map<String, AttributeValue> storedTooDeep = new HashMap<>(stored);
    storedTooDeep.put("signed", nestedMaps(32));
    InvalidItemException onEncrypt =
        assertThrowsExactly(InvalidItemException.class, () -> encryptor.encryptItem(overLimit));
    InvalidItemException onDecrypt =
        assertThrowsExactly(InvalidItemException.class, () -> encryptor.decryptItem(storedTooDeep));
    assertEquals(
        "Depth of attribute structure to serialize exceeds limit of 32", onEncrypt.getMessage());
    assertEquals(
        "Depth of attribute structure to serialize exceeds limit of 32", onDecrypt.getMessage());
    assertNull(onEncrypt.getCause());
  }

  private static void roundTripWithAttributeNamed(String name) {
    DynamoDbItemEncryptor encryptor =
        DynamoDbItemEncryptor.builder()
            .logicalTableName("table")
            .schema(
                ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign(name).build())
            .keyring(keyring())
            .build();
    Map<String, AttributeValue> item =
        TestMaps.mapOf("pk", AttributeValue.fromS("key"), name, AttributeValue.fromS("v"));
    assertEquals(
        item, encryptor.decryptItem(encryptor.encryptItem(item).encryptedItem()).plaintextItem());
  }

  // Dafny's item encryptor checks each top-level name with DDB.IsValid_AttributeName: at most
  // 65535 UTF-16 code units. 65535 two-byte characters (131070 UTF-8 bytes) are still accepted,
  // and 32768 supplementary characters (32768 code points, 65536 code units) are not.
  @Test
  void anAttributeNameOver65535CodeUnitsIsAnInvalidItem() {
    roundTripWithAttributeNamed(TestStrings.repeat("a", 65535));
    roundTripWithAttributeNamed(TestStrings.repeat("\u00e9", 65535));
    InvalidItemException oneTooMany =
        assertThrowsExactly(
            InvalidItemException.class,
            () -> roundTripWithAttributeNamed(TestStrings.repeat("a", 65536)));
    InvalidItemException supplementary =
        assertThrowsExactly(
            InvalidItemException.class,
            () -> roundTripWithAttributeNamed(TestStrings.repeat("\uD83D\uDE00", 32768)));
    assertEquals(
        "Attribute name must be at most 65535 UTF-16 code units long.", oneTooMany.getMessage());
    assertEquals(
        "Attribute name must be at most 65535 UTF-16 code units long.", supplementary.getMessage());
  }
}
