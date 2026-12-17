// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.internal.Terminal;

class DynamoDbStructuredConverterItemLayerTest {

  private static AttributeValue bin(int... values) {
    byte[] out = new byte[values.length];
    for (int i = 0; i < values.length; i++) {
      out[i] = (byte) values[i];
    }
    return AttributeValue.fromB(SdkBytes.fromByteArray(out));
  }

  // Port of Dafny TestStructuredToItemEncryptKeepsReservedAttributes (DB-ESDK #2402,
  // main 2c5c6d2e, test/DynamoToStruct.dfy): a reserved attribute of the plaintext
  // item survives encrypt.
  @Test
  void structuredToItemEncryptKeepsReservedAttributes() {
    Map<String, AttributeValue> item = new LinkedHashMap<>();
    item.put("key1", AttributeValue.fromS("hello"));
    item.put("aws_dbe_v_1", AttributeValue.fromS(" "));
    Map<String, CryptoAction> actions = Collections.singletonMap("key1", CryptoAction.SIGN_ONLY);

    Map<String, AttributeValue> encrypted =
        DynamoDbStructuredConverter.structuredToItemEncrypt(
            DynamoDbStructuredConverter.itemToStructured(item, actions), item, actions);

    assertEquals(item, encrypted);
  }

  @Test
  void itemToStructuredOmitsUnsignedDoNothingButKeepsReserved() {
    Map<String, AttributeValue> item = new LinkedHashMap<>();
    item.put("enc", AttributeValue.fromS("secret"));
    item.put("plain", AttributeValue.fromN("5"));
    item.put("skip", AttributeValue.fromS("ignored"));
    item.put("aws_dbe_head", bin(9));
    Map<String, CryptoAction> actions =
        TestMaps.mapOf(
            "enc",
            CryptoAction.ENCRYPT_AND_SIGN,
            "plain",
            CryptoAction.SIGN_ONLY,
            "skip",
            CryptoAction.DO_NOTHING);
    // aws_dbe_head is absent from actions but kept because it is reserved-prefix.

    Map<String, Terminal> structured = DynamoDbStructuredConverter.itemToStructured(item, actions);

    assertEquals(new HashSet<>(Arrays.asList("enc", "plain", "aws_dbe_head")), structured.keySet());
    assertEquals(
        AttributeValue.fromS("secret"),
        DynamoDbStructuredConverter.structuredToAttribute(structured.get("enc")));
    assertEquals(
        AttributeValue.fromN("5"),
        DynamoDbStructuredConverter.structuredToAttribute(structured.get("plain")));
  }

  @Test
  void structuredToItemEncryptReplacesEncryptedPassesThroughOthersAndAddsReserved() {
    Map<String, AttributeValue> original = new LinkedHashMap<>();
    original.put("enc", AttributeValue.fromS("secret"));
    original.put("sign", AttributeValue.fromN("7"));
    original.put("plain", AttributeValue.fromS("keep"));
    Map<String, CryptoAction> actions =
        TestMaps.mapOf(
            "enc",
            CryptoAction.ENCRYPT_AND_SIGN,
            "sign",
            CryptoAction.SIGN_ONLY,
            "plain",
            CryptoAction.DO_NOTHING);

    Map<String, Terminal> s = new LinkedHashMap<>();
    s.put(
        "enc",
        DynamoDbStructuredConverter.attributeToStructured(
            bin(1, 2, 3))); // stands in for ciphertext
    s.put("sign", DynamoDbStructuredConverter.attributeToStructured(AttributeValue.fromN("7")));
    // Added by StructuredEncryption, not in the original item.
    s.put("aws_dbe_head", DynamoDbStructuredConverter.attributeToStructured(bin(9, 9)));

    Map<String, AttributeValue> item =
        DynamoDbStructuredConverter.structuredToItemEncrypt(s, original, actions);

    assertEquals(
        new HashSet<>(Arrays.asList("enc", "sign", "plain", "aws_dbe_head")), item.keySet());
    assertEquals(
        bin(1, 2, 3), item.get("enc")); // ENCRYPT_AND_SIGN -> re-serialized structured value
    assertEquals(AttributeValue.fromN("7"), item.get("sign")); // signed -> original passthrough
    assertEquals(
        AttributeValue.fromS("keep"), item.get("plain")); // DO_NOTHING -> original passthrough
    assertEquals(bin(9, 9), item.get("aws_dbe_head")); // reserved, added from structured map
  }

  @Test
  void structuredToItemDecryptDecryptsPassesThroughAndDropsReserved() {
    Map<String, AttributeValue> original = new LinkedHashMap<>();
    original.put("enc", bin(1, 2, 3)); // stored ciphertext
    original.put("sign", AttributeValue.fromN("7"));
    original.put("plain", AttributeValue.fromS("keep"));
    original.put("aws_dbe_head", bin(9));
    original.put("aws_dbe_foot", bin(8));
    Map<String, CryptoAction> actions =
        TestMaps.mapOf(
            "enc",
            CryptoAction.ENCRYPT_AND_SIGN,
            "sign",
            CryptoAction.SIGN_ONLY,
            "plain",
            CryptoAction.DO_NOTHING);

    Map<String, Terminal> s = new LinkedHashMap<>();
    s.put(
        "enc",
        DynamoDbStructuredConverter.attributeToStructured(
            AttributeValue.fromS("secret"))); // decrypted value
    s.put("sign", DynamoDbStructuredConverter.attributeToStructured(AttributeValue.fromN("7")));

    Map<String, AttributeValue> item =
        DynamoDbStructuredConverter.structuredToItemDecrypt(s, original, actions);

    assertEquals(new HashSet<>(Arrays.asList("enc", "sign", "plain")), item.keySet());
    assertEquals(AttributeValue.fromS("secret"), item.get("enc")); // decrypted from structured map
    assertEquals(AttributeValue.fromN("7"), item.get("sign")); // signed -> original passthrough
    assertEquals(
        AttributeValue.fromS("keep"), item.get("plain")); // DO_NOTHING -> original passthrough
    assertFalse(item.containsKey("aws_dbe_head")); // reserved header dropped
    assertFalse(item.containsKey("aws_dbe_foot")); // reserved footer dropped
  }
}
