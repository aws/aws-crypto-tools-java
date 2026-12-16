// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.registry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * Exercises the {@link NativeItemEncryptorClient} seam end to end through a real
 * native MPL CMM (offline, Raw AES keyring), recording what the seam asks the CMM
 * for: the item base context on encrypt, joined in the version-2 case (a
 * SIGN_AND_INCLUDE attribute) with StructuredEncryption's contribution, and the same
 * context reproduced on decrypt. Interop with the
 * Dafny item encryptor is checked across the wire by {@code make orchestrate}; this
 * server links no Dafny-compiled code, tests included.
 */
class NativeItemEncryptorClientSeamTest {

  private static final String TABLE = "table";
  private static final String PARTITION = "pk";

  private RecordingCmm cmm;

  @BeforeEach
  void setUp() {
    byte[] wrappingKey = new byte[32];
    java.util.Arrays.fill(wrappingKey, (byte) 0x2a);
    cmm = new RecordingCmm(
      DefaultCryptographicMaterialsManager.create(
        RawAesKeyring
          .builder()
          .keyNamespace("ns")
          .keyName("key")
          .wrappingKey(wrappingKey)
          .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
          .build()
      )
    );
  }

  @Test
  void nativeRoundTripV1() throws DbesdkClientException {
    NativeItemEncryptorClient client = nativeClient(v1Schema().build());
    Map<String, AttributeValue> encrypted = client.encryptItem(item());
    assertRecovered(client.decryptItem(encrypted));

    // Version 1 binds the table, the partition key name, and the key value.
    Set<String> v1Keys = Set.of(
      "aws-crypto-table-name",
      "aws-crypto-partition-name",
      "aws-crypto-attr." + PARTITION
    );
    assertEquals(v1Keys, cmm.encryptRequests.get(0).encryptionContext().keySet());
    assertEquals(v1Keys, Set.copyOf(cmm.encryptRequests.get(0).requiredEncryptionContextKeys()));
    assertEquals(
      cmm.encryptRequests.get(0).encryptionContext(),
      cmm.decryptRequests.get(0).reproducedEncryptionContext().orElseThrow()
    );
  }

  @Test
  void nativeRoundTripV2() throws DbesdkClientException {
    // A SIGN_AND_INCLUDE partition key forces version 2; the key value is bound
    // in the encryption context via both the item base context and the V2 context.
    NativeItemEncryptorClient client = nativeClient(
      v1Schema().signAndIncludePrimaryKeysInEncryptionContext(true).build()
    );

    Map<String, AttributeValue> encrypted = client.encryptItem(item());
    assertRecovered(client.decryptItem(encrypted));

    // The item base context (table and key names) joins StructuredEncryption's
    // version-2 contribution (the key value and the legend), all required.
    Set<String> v2Keys = Set.of(
      "aws-crypto-table-name",
      "aws-crypto-partition-name",
      "aws-crypto-attr." + PARTITION,
      "aws-crypto-legend"
    );
    assertEquals(v2Keys, cmm.encryptRequests.get(0).encryptionContext().keySet());
    assertEquals(v2Keys, Set.copyOf(cmm.encryptRequests.get(0).requiredEncryptionContextKeys()));
    assertEquals(
      cmm.encryptRequests.get(0).encryptionContext(),
      cmm.decryptRequests.get(0).reproducedEncryptionContext().orElseThrow()
    );
  }

  // DB-ESDK #2402 (main 2c5c6d2e): encrypt keeps a reserved aws_dbe_* attribute
  // of the plaintext item, such as the beacon version tag the transforms add, as
  // Dafny's TestStructuredToItemEncryptKeepsReservedAttributes pins; decrypt
  // still drops it.
  @Test
  void encryptKeepsReservedAttributesDecryptDropsThem() throws DbesdkClientException {
    NativeItemEncryptorClient client = nativeClient(v1Schema().build());
    Map<String, AttributeValue> plaintext = item();
    plaintext.put("aws_dbe_v_1", AttributeValue.fromS(" "));

    Map<String, AttributeValue> encrypted = client.encryptItem(plaintext);
    assertEquals(AttributeValue.fromS(" "), encrypted.get("aws_dbe_v_1"));

    Map<String, AttributeValue> decrypted = client.decryptItem(encrypted);
    assertRecovered(decrypted);
    assertFalse(decrypted.containsKey("aws_dbe_v_1"));
  }

  @Test
  void forcePlaintextWriteIsPassthrough() throws DbesdkClientException {
    NativeItemEncryptorClient client = new NativeItemEncryptorClient(
      encryptor(v1Schema().build())
        .plaintextOverride(PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
        .build()
    );

    Map<String, AttributeValue> encrypted = client.encryptItem(item());
    assertEquals(item(), encrypted);
    assertFalse(encrypted.containsKey("aws_dbe_head"));
  }

  private NativeItemEncryptorClient nativeClient(ItemEncryptionSchema schema) {
    return new NativeItemEncryptorClient(encryptor(schema).build());
  }

  private DynamoDbItemEncryptor.Builder encryptor(ItemEncryptionSchema schema) {
    return DynamoDbItemEncryptor.builder().logicalTableName(TABLE).schema(schema).cmm(cmm);
  }

  private static ItemEncryptionSchema.Builder v1Schema() {
    return ItemEncryptionSchema
      .builder()
      .partitionKeyName(PARTITION)
      .encryptAndSign("enc")
      .signOnly("sign")
      .doNothing("plain");
  }

  private static Map<String, AttributeValue> item() {
    Map<String, AttributeValue> item = new LinkedHashMap<>();
    item.put(PARTITION, AttributeValue.fromS("id-1"));
    item.put("enc", AttributeValue.fromS("secret"));
    item.put("sign", AttributeValue.fromN("7"));
    item.put("plain", AttributeValue.fromS("keep"));
    return item;
  }

  private static void assertRecovered(Map<String, AttributeValue> decrypted) {
    assertEquals(AttributeValue.fromS("id-1"), decrypted.get(PARTITION));
    assertEquals(AttributeValue.fromS("secret"), decrypted.get("enc"));
    assertEquals(AttributeValue.fromN("7"), decrypted.get("sign"));
    assertEquals(AttributeValue.fromS("keep"), decrypted.get("plain"));
  }
}
