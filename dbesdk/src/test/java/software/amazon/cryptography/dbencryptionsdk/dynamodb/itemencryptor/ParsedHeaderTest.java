// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;

class ParsedHeaderTest {

  private static final DbeAlgorithmSuite SUITE =
      DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384;

  private static DynamoDbItemEncryptor encryptor(
      ItemEncryptionSchema schema, PlaintextOverride override) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(schema)
        .keyring(
            RawAesKeyring.builder()
                .keyNamespace("ns")
                .keyName("name")
                .wrappingKey(new byte[32])
                .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                .build())
        .algorithmSuite(SUITE)
        .plaintextOverride(override)
        .build();
  }

  // A version 1 context carries only the primary key, so that is the whole selector context.
  // Decrypt reads back what encrypt wrote.
  @Test
  void encryptAndDecryptReportTheSameHeader() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .sortKeyName("sk")
            .encryptAndSign("secret")
            .doNothingPrefix(":")
            .build();
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "sk", AttributeValue.fromN("7"),
            "secret", AttributeValue.fromS("hidden"),
            ":free", AttributeValue.fromS("unsigned"));
    DynamoDbItemEncryptor encryptor =
        encryptor(schema, PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    EncryptItemResponse encrypted = encryptor.encryptItem(item);
    ParsedHeader header = encrypted.parsedHeader().get();

    assertEquals(SUITE, header.algorithmSuite());
    assertEquals(
        TestMaps.mapOf(
            "pk",
            CryptoAction.SIGN_ONLY,
            "sk",
            CryptoAction.SIGN_ONLY,
            "secret",
            CryptoAction.ENCRYPT_AND_SIGN),
        header.signedAttributeActions());
    assertEquals(1, header.encryptedDataKeys().size());
    assertEquals("ns", header.encryptedDataKeys().get(0).keyProviderId());
    // pk is S "key" (type 0x0001), sk is N "7" (type 0x0002), each base64 of type ID and value.
    assertEquals(
        TestMaps.mapOf(
            "aws-crypto-table-name", "table",
            "aws-crypto-partition-name", "pk",
            "aws-crypto-sort-name", "sk",
            "aws-crypto-attr.pk", "AAFrZXk=",
            "aws-crypto-attr.sk", "AAI3"),
        header.encryptionContext());
    // The item encryptor rebuilds its context on decrypt, so none of it is stored in the header.
    assertTrue(header.storedEncryptionContext().isEmpty());
    assertEquals(
        TestMaps.mapOf("pk", AttributeValue.fromS("key"), "sk", AttributeValue.fromN("7")),
        header.selectorContext());

    assertEquals(header, encryptor.decryptItem(encrypted.encryptedItem()).parsedHeader().get());
  }

  // A version 2 context names the signAndIncludeInEncryptionContext attributes, so the selector
  // context has them, decoded by their legend, plus the table and key names.
  @Test
  void versionTwoSelectorContextHasTheIncludedAttributes() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .signAndIncludeInEncryptionContext("tenant", "count", "flag")
            .build();
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "tenant", AttributeValue.fromS("acme"),
            "count", AttributeValue.fromN("3"),
            "flag", AttributeValue.fromBool(true));
    DynamoDbItemEncryptor encryptor =
        encryptor(schema, PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
    EncryptItemResponse encrypted = encryptor.encryptItem(item);
    ParsedHeader header = encrypted.parsedHeader().get();
    // Decrypt rebuilds the context through a different path, so it is checked too.
    assertEquals(header, encryptor.decryptItem(encrypted.encryptedItem()).parsedHeader().get());
    assertEquals(
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "tenant", AttributeValue.fromS("acme"),
            "count", AttributeValue.fromN("3"),
            "flag", AttributeValue.fromBool(true),
            "aws_dbe_table_name", AttributeValue.fromS("table"),
            "aws_dbe_partition_name", AttributeValue.fromS("pk")),
        header.selectorContext());
  }

  @Test
  void plaintextPassthroughHasNoHeader() {
    ItemEncryptionSchema schema = ItemEncryptionSchema.builder().partitionKeyName("pk").build();
    Map<String, AttributeValue> item = Collections.singletonMap("pk", AttributeValue.fromS("key"));
    DynamoDbItemEncryptor plaintext =
        encryptor(schema, PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ);
    assertFalse(plaintext.encryptItem(item).parsedHeader().isPresent());
    assertFalse(plaintext.decryptItem(item).parsedHeader().isPresent());
  }
}
