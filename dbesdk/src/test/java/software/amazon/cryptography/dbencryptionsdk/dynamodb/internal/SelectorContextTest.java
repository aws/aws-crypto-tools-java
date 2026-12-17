// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;

// The failures of Dafny's ConvertContextForSelector (DynamoDbItemEncryptor Util.dfy), which
// valid encryption reaches only through a CMM that rewrites the context.
class SelectorContextTest {

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  // UTF8(Base64(typeId ++ value)) for an S value.
  private static byte[] stringTerminal(String value) {
    byte[] bytes = utf8(value);
    byte[] serialized = new byte[2 + bytes.length];
    serialized[1] = 0x01;
    System.arraycopy(bytes, 0, serialized, 2, bytes.length);
    return Base64.getEncoder().encode(serialized);
  }

  private static Map<String, byte[]> v1() {
    Map<String, byte[]> context = new HashMap<>();
    context.put("aws-crypto-table-name", utf8("t"));
    context.put("aws-crypto-partition-name", utf8("pk"));
    context.put("aws-crypto-attr.pk", stringTerminal("key"));
    return context;
  }

  private static String failure(Map<String, byte[]> context) {
    return assertThrowsExactly(InvalidItemException.class, () -> SelectorContext.of(context))
        .getMessage();
  }

  @Test
  void versionOneKeys() {
    assertEquals(
        Collections.singletonMap("pk", AttributeValue.fromS("key")), SelectorContext.of(v1()));
  }

  @Test
  void missingKeyEntriesFail() {
    Map<String, byte[]> noName = v1();
    noName.remove("aws-crypto-partition-name");
    assertEquals("Invalid encryption context: Missing partition name", failure(noName));
    Map<String, byte[]> noValue = v1();
    noValue.remove("aws-crypto-attr.pk");
    assertEquals("Invalid encryption context: Missing partition value", failure(noValue));
    Map<String, byte[]> noSortValue = v1();
    noSortValue.put("aws-crypto-sort-name", utf8("sk"));
    assertEquals("Invalid encryption context: Missing sort value", failure(noSortValue));
  }

  // The legend has one character per aws-crypto-attr. entry, in UTF-8 key order: "c" < "pk".
  @Test
  void legendMustMatchTheAttributes() {
    Map<String, byte[]> v2 = new HashMap<>(v1());
    v2.put("aws-crypto-attr.pk", utf8("key"));
    v2.put("aws-crypto-attr.c", utf8("null"));
    v2.put("aws-crypto-legend", utf8("LS"));
    assertEquals(
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "c", AttributeValue.fromNul(true),
            "aws_dbe_table_name", AttributeValue.fromS("t"),
            "aws_dbe_partition_name", AttributeValue.fromS("pk")),
        SelectorContext.of(v2));
    v2.put("aws-crypto-legend", utf8("L"));
    assertEquals("Encryption Context Legend is too short.", failure(v2));
    v2.put("aws-crypto-legend", utf8("LSS"));
    assertEquals("Encryption Context Legend is too long.", failure(v2));
    v2.put("aws-crypto-legend", utf8("XS"));
    assertEquals("Encryption Context Legend has unexpected character : 'X'.", failure(v2));
    v2.put("aws-crypto-legend", utf8("SL"));
    assertEquals("Encryption Context literal value is not true, false or null.", failure(v2));
  }

  // Dafny's Base64.Decode takes only the canonical padded form; the JDK decoder takes more.
  @Test
  void onlyCanonicalBase64IsAccepted() {
    Map<String, byte[]> unpadded = v1();
    unpadded.put("aws-crypto-attr.pk", utf8("AAFrZXk"));
    assertEquals("The encoding is malformed", failure(unpadded));
    // "AAF=" decodes to 00 01 with nonzero padding bits; the canonical form is "AAE=".
    Map<String, byte[]> paddingBits = v1();
    paddingBits.put("aws-crypto-attr.pk", utf8("AAF="));
    assertEquals("The encoding is malformed", failure(paddingBits));
    Map<String, byte[]> tooShort = v1();
    tooShort.put("aws-crypto-attr.pk", Base64.getEncoder().encode(new byte[] {0x00}));
    assertEquals(
        "Invalid serialization of DDB Attribute in encryption context.", failure(tooShort));
  }

  // Dafny's attribute names may be empty (DDB.IsValid_AttributeName is 0 to 65535 characters).
  @Test
  void anEmptyAttributeNameIsAllowed() {
    Map<String, byte[]> context = v1();
    context.put("aws-crypto-partition-name", utf8(""));
    context.put("aws-crypto-attr.", stringTerminal("key"));
    assertEquals(AttributeValue.fromS("key"), SelectorContext.of(context).get(""));
  }

  // U+FFFD sorts before U+10000 by UTF-8 bytes (EF BF BD < F0 90 80 80), after it by UTF-16
  // (FFFD > D800), so the legend order tells the two apart.
  @Test
  void legendOrderIsByUtf8Bytes() {
    Map<String, byte[]> v2 = new HashMap<>(v1());
    v2.put("aws-crypto-attr.pk", utf8("key"));
    v2.put("aws-crypto-attr.\uFFFD", utf8("1"));
    v2.put("aws-crypto-attr.\uD800\uDC00", utf8("true"));
    v2.put("aws-crypto-legend", utf8("SNL"));
    Map<String, AttributeValue> selector = SelectorContext.of(v2);
    assertEquals(AttributeValue.fromN("1"), selector.get("\uFFFD"));
    assertEquals(AttributeValue.fromBool(true), selector.get("\uD800\uDC00"));
  }

  @Test
  void versionTwoBinaryLegendAndSortName() {
    Map<String, byte[]> v2 = new HashMap<>(v1());
    v2.put("aws-crypto-sort-name", utf8("sk"));
    v2.put("aws-crypto-attr.pk", utf8("key"));
    v2.put("aws-crypto-attr.sk", stringTerminal("sorted"));
    v2.put("aws-crypto-legend", utf8("SB"));
    Map<String, AttributeValue> selector = SelectorContext.of(v2);
    assertEquals(AttributeValue.fromS("sorted"), selector.get("sk"));
    assertEquals(AttributeValue.fromS("sk"), selector.get("aws_dbe_sort_name"));
    v2.remove("aws-crypto-table-name");
    assertEquals("Internal error, table name not in encryption context.", failure(v2));
  }
}
