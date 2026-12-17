// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.GenerationMode;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.DynamoDbStructuredConverter;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * Properties of the item encryptor over generated items and attribute actions: decrypting an
 * encrypted item returns the original item, and every ENCRYPT_AND_SIGN attribute is stored as a
 * binary that carries the original type ID and is not the plaintext value.
 */
class DynamoDbItemEncryptorPropertyTest {

  private static final class Field {
    final CryptoAction action;
    final AttributeValue value;

    Field(CryptoAction action, AttributeValue value) {
      this.action = action;
      this.value = value;
    }
  }

  @Property(tries = 200, generation = GenerationMode.RANDOMIZED)
  void encryptThenDecryptReturnsTheItem(@ForAll("fields") List<Field> fields) {
    Map<String, AttributeValue> item = item(fields);
    DynamoDbItemEncryptor encryptor = encryptor(fields);

    Map<String, AttributeValue> encrypted = encryptor.encryptItem(item).encryptedItem();
    Map<String, AttributeValue> decrypted = encryptor.decryptItem(encrypted).plaintextItem();

    assertEquals(item, decrypted);
    Set<String> storedNames = new HashSet<>(item.keySet());
    storedNames.add("aws_dbe_head");
    storedNames.add("aws_dbe_foot");
    assertEquals(storedNames, encrypted.keySet());
    assertEquals(item.get("pk"), encrypted.get("pk"));
    for (int i = 0; i < fields.size(); i++) {
      Field field = fields.get(i);
      AttributeValue stored = encrypted.get(name(i));
      if (field.action == CryptoAction.ENCRYPT_AND_SIGN) {
        byte[] plaintext = DynamoDbStructuredConverter.attributeToStructured(field.value).value();
        byte[] typeId = DynamoDbStructuredConverter.attributeToStructured(field.value).typeId();
        byte[] ciphertext = stored.b().asByteArray();
        // The stored value is the 2-byte original type ID, the AES-GCM ciphertext and its
        // 16-byte tag (ddb-attribute-serialization.md, Crypt.dfy).
        assertArrayEquals(typeId, new byte[] {ciphertext[0], ciphertext[1]});
        assertEquals(2 + plaintext.length + 16, ciphertext.length);
        // A short ciphertext can equal its plaintext by chance (1 in 256 for one byte); at 16
        // bytes the chance is 2^-128.
        if (plaintext.length >= 16) {
          assertFalse(
              Arrays.equals(plaintext, Arrays.copyOfRange(ciphertext, 2, 2 + plaintext.length)));
        }
      } else {
        assertEquals(field.value, stored);
      }
    }
  }

  @Provide
  Arbitrary<List<Field>> fields() {
    Arbitrary<Field> field =
        Combinators.combine(Arbitraries.of(CryptoAction.class), values()).as(Field::new);
    return field.list().ofMinSize(0).ofMaxSize(8);
  }

  private static Arbitrary<AttributeValue> values() {
    Arbitrary<AttributeValue> scalars =
        Arbitraries.oneOf(
            Arbitraries.strings().ofMinLength(0).ofMaxLength(20).map(AttributeValue::fromS),
            Arbitraries.longs().map(n -> AttributeValue.fromN(Long.toString(n))),
            Arbitraries.bytes()
                .array(byte[].class)
                .ofMinSize(0)
                .ofMaxSize(20)
                .map(bytes -> AttributeValue.fromB(SdkBytes.fromByteArray(bytes))),
            Arbitraries.of(true, false).map(AttributeValue::fromBool),
            Arbitraries.just(AttributeValue.fromNul(true)));
    return Arbitraries.oneOf(
        scalars,
        scalars.list().ofMaxSize(3).map(AttributeValue::fromL),
        Arbitraries.maps(Arbitraries.strings().alpha().ofMinLength(1).ofMaxLength(5), scalars)
            .ofMaxSize(3)
            .map(AttributeValue::fromM));
  }

  private static Map<String, AttributeValue> item(List<Field> fields) {
    Map<String, AttributeValue> item = new HashMap<>();
    item.put("pk", AttributeValue.fromS("key"));
    for (int i = 0; i < fields.size(); i++) {
      item.put(name(i), fields.get(i).value);
    }
    return item;
  }

  private static DynamoDbItemEncryptor encryptor(List<Field> fields) {
    ItemEncryptionSchema.Builder schema = ItemEncryptionSchema.builder().partitionKeyName("pk");
    for (int i = 0; i < fields.size(); i++) {
      switch (fields.get(i).action) {
        case ENCRYPT_AND_SIGN:
          schema.encryptAndSign(name(i));
          break;
        case SIGN_ONLY:
          schema.signOnly(name(i));
          break;
        case SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT:
          // With any such attribute, the partition key must be in the context too.
          schema.signAndIncludeInEncryptionContext(name(i));
          schema.signAndIncludePrimaryKeysInEncryptionContext(true);
          break;
        case DO_NOTHING:
          schema.doNothing(name(i));
          break;
      }
    }
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(schema.build())
        .keyring(
            RawAesKeyring.builder()
                .keyNamespace("ns")
                .keyName("name")
                .wrappingKey(new byte[32])
                .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                .build())
        .algorithmSuite(DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384)
        .build();
  }

  private static String name(int index) {
    return "f" + index;
  }
}
