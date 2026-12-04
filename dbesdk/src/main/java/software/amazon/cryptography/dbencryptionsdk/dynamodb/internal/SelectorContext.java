// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoToStruct;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoToStructException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;

/**
 * Turns an item's encryption context back into DynamoDB attribute values, the way a branch key ID
 * supplier is shown it (Dafny {@code ConvertContextForSelector}, DynamoDbItemEncryptor
 * {@code Util.dfy}; spec {@code ddb-encryption-branch-key-id-supplier.md#behavior}).
 */
public final class SelectorContext {

  private static final String TABLE_NAME = "aws-crypto-table-name";
  private static final String PARTITION_NAME = "aws-crypto-partition-name";
  private static final String SORT_NAME = "aws-crypto-sort-name";
  private static final String ATTR_PREFIX = "aws-crypto-attr.";
  private static final String LEGEND = "aws-crypto-legend";

  private static final String SELECTOR_TABLE_NAME = "aws_dbe_table_name";
  private static final String SELECTOR_PARTITION_NAME = "aws_dbe_partition_name";
  private static final String SELECTOR_SORT_NAME = "aws_dbe_sort_name";

  private static final int MAX_ATTRIBUTE_NAME_LENGTH = 65535;
  // Dafny Base64.Decode's message.
  private static final String MALFORMED_BASE64 = "The encoding is malformed";

  private SelectorContext() {}

  /**
   * The selector context of {@code context}, in a new mutable map.
   *
   * @throws InvalidItemException if the context lacks the partition name or value, names
   *     a sort key without its value, or holds a value that does not deserialize
   */
  public static Map<String, AttributeValue> of(Map<String, byte[]> context) {
    byte[] partitionName = context.get(PARTITION_NAME);
    if (partitionName == null) {
      throw failure("Invalid encryption context: Missing partition name");
    }
    String partitionValueKey = ATTR_PREFIX + decode(partitionName);
    if (!context.containsKey(partitionValueKey)) {
      throw failure("Invalid encryption context: Missing partition value");
    }
    byte[] sortName = context.get(SORT_NAME);
    String sortValueKey = sortName == null ? null : ATTR_PREFIX + decode(sortName);
    if (sortValueKey != null && !context.containsKey(sortValueKey)) {
      throw failure("Invalid encryption context: Missing sort value");
    }

    byte[] legend = context.get(LEGEND);
    if (legend == null) {
      // Version 1 context: only the key values, each a base64 terminal.
      Map<String, AttributeValue> key = new HashMap<>();
      addTerminal(key, partitionValueKey, context.get(partitionValueKey));
      if (sortValueKey != null) {
        addTerminal(key, sortValueKey, context.get(sortValueKey));
      }
      return key;
    }
    Map<String, AttributeValue> selector = v2Attributes(context, decode(legend));
    byte[] tableName = context.get(TABLE_NAME);
    if (tableName == null) {
      throw failure("Internal error, table name not in encryption context.");
    }
    selector.put(SELECTOR_TABLE_NAME, AttributeValue.fromS(decode(tableName)));
    selector.put(SELECTOR_PARTITION_NAME, AttributeValue.fromS(decode(partitionName)));
    if (sortName != null) {
      selector.put(SELECTOR_SORT_NAME, AttributeValue.fromS(decode(sortName)));
    }
    return selector;
  }

  // GetV2AttrMap: the legend has one character per attribute entry, in the order of the entries'
  // keys sorted by their UTF-8 bytes.
  private static Map<String, AttributeValue> v2Attributes(Map<String, byte[]> context, String legend) {
    byte[][] attributeKeys = context
      .keySet()
      .stream()
      .filter(key -> key.length() > ATTR_PREFIX.length() && key.startsWith(ATTR_PREFIX))
      .map(key -> key.getBytes(StandardCharsets.UTF_8))
      .sorted(Arrays::compareUnsigned)
      .toArray(byte[][]::new);
    Map<String, AttributeValue> attributes = new HashMap<>();
    for (int i = 0; i < attributeKeys.length; i++) {
      if (i >= legend.length()) {
        throw failure("Encryption Context Legend is too short.");
      }
      String key = new String(attributeKeys[i], StandardCharsets.UTF_8);
      attributes.put(attributeName(key), legendValue(context.get(key), legend.charAt(i)));
    }
    if (attributeKeys.length < legend.length()) {
      throw failure("Encryption Context Legend is too long.");
    }
    return attributes;
  }

  private static AttributeValue legendValue(byte[] value, char legend) {
    switch (legend) {
      case 'S':
        return AttributeValue.fromS(decode(value));
      case 'N':
        return AttributeValue.fromN(decode(value));
      case 'L':
        return literal(decode(value));
      case 'B':
        return terminalValue(value);
      default:
        throw failure("Encryption Context Legend has unexpected character : '" + legend + "'.");
    }
  }

  private static AttributeValue literal(String value) {
    switch (value) {
      case "true":
        return AttributeValue.fromBool(true);
      case "false":
        return AttributeValue.fromBool(false);
      case "null":
        return AttributeValue.fromNul(true);
      default:
        throw failure("Encryption Context literal value has unexpected value : '" + value + "'.");
    }
  }

  private static void addTerminal(Map<String, AttributeValue> key, String contextKey, byte[] value) {
    key.put(attributeName(contextKey), terminalValue(value));
  }

  // DecodeTerminal then BytesToAttr: UTF-8, base64, then a two-byte type ID and the value.
  private static AttributeValue terminalValue(byte[] encoded) {
    // Dafny's Base64.Decode accepts only the canonical, padded encoding; the JDK decoder also
    // accepts a missing final padding and nonzero padding bits, so re-encoding must match.
    String base64 = decode(encoded);
    byte[] serialized;
    try {
      serialized = Base64.getDecoder().decode(base64);
    } catch (IllegalArgumentException e) {
      throw failure(MALFORMED_BASE64);
    }
    if (!Base64.getEncoder().encodeToString(serialized).equals(base64)) {
      throw failure(MALFORMED_BASE64);
    }
    if (serialized.length < 2) {
      throw failure("Invalid serialization of DDB Attribute in encryption context.");
    }
    Terminal terminal = new Terminal(
      Arrays.copyOfRange(serialized, 2, serialized.length),
      Arrays.copyOfRange(serialized, 0, 2)
    );
    try {
      return DynamoToStruct.structuredToAttr(terminal);
    } catch (DynamoToStructException e) {
      throw failure(e.getMessage());
    }
  }

  // Dafny's DDB.IsValid_AttributeName: at most 65535 UTF-16 code units, and empty is allowed.
  private static String attributeName(String contextKey) {
    String name = contextKey.substring(ATTR_PREFIX.length());
    if (name.length() > MAX_ATTRIBUTE_NAME_LENGTH) {
      throw failure("Invalid serialization of DDB Attribute in encryption context.");
    }
    return name;
  }

  private static String decode(byte[] utf8) {
    try {
      return StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(utf8))
        .toString();
    } catch (CharacterCodingException e) {
      throw failure("Invalid UTF-8 in encryption context.");
    }
  }

  private static InvalidItemException failure(String message) {
    return InvalidItemException.builder().message(message).build();
  }
}
