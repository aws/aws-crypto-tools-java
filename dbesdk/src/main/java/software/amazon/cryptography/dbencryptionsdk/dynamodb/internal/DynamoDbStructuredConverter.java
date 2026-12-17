// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.NumberNormalizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.internal.Terminal;
import software.amazon.cryptography.structuredencryption.internal.UnsignedBytes;

/**
 * Converts DynamoDB items and attributes to and from StructuredEncryption's structured data
 * (DynamoToStruct.dfy): an item becomes a map of {@link Terminal}s, and each {@link AttributeValue}
 * becomes one terminal (value bytes + a 2-byte type id).
 *
 * <p>Top-level values carry no length/type prefix (the type id travels on the
 * terminal); every nested element inside a set, list, or map is prefixed with
 * its 2-byte type id and a big-endian 4-byte length. Sets and maps are
 * canonicalized on encode: string/number set entries and map keys are ordered by
 * UTF-16 binary order, binary set entries by their raw bytes; lists keep their
 * order. Numbers are DynamoDB-normalized (see {@link NumberNormalizer}).
 *
 * <p>A value that can't be converted, in either direction, throws {@link InvalidItemException},
 * with a message that names what is wrong without the value. The query rewrite reports the same
 * failure for a request's value as {@code UnsupportedRequestException}.
 */
public final class DynamoDbStructuredConverter {

  static final byte[] STRING = { 0x00, 0x01 };
  static final byte[] NUMBER = { 0x00, 0x02 };
  static final byte[] BINARY = { (byte) 0xFF, (byte) 0xFF };
  static final byte[] BOOLEAN = { 0x00, 0x04 };
  static final byte[] NULL = { 0x00, 0x00 };
  static final byte[] STRING_SET = { 0x01, 0x01 };
  static final byte[] NUMBER_SET = { 0x01, 0x02 };
  static final byte[] BINARY_SET = { 0x01, (byte) 0xFF };
  static final byte[] MAP = { 0x02, 0x00 };
  static final byte[] LIST = { 0x03, 0x00 };

  private static final int MAX_STRUCTURE_DEPTH = 32;
  private static final int TYPE_ID_LENGTH = 2;
  private static final int LENGTH_FIELD_LENGTH = 4;
  private static final int MAX_ATTRIBUTE_NAME_LENGTH = 65535;

  // Attribute names beginning with this prefix (e.g. aws_dbe_head, aws_dbe_foot)
  // are reserved by the encryption client and never configured as signed/encrypted.
  private static final String RESERVED_PREFIX = "aws_dbe_";

  private DynamoDbStructuredConverter() {}

  /** Serialize a DynamoDB attribute to a terminal (top-level: no length/type prefix). */
  public static Terminal attributeToStructured(AttributeValue attribute) {
    return new Terminal(attributeToBytes(attribute, false, 1), attributeToTypeId(attribute));
  }

  /** Deserialize a terminal back to a DynamoDB attribute. Rejects trailing bytes. */
  public static AttributeValue structuredToAttribute(Terminal terminal) {
    if (terminal.typeId().length != TYPE_ID_LENGTH) {
      throw InvalidItemException
        .builder()
        .message("Type ID must be two bytes")
        .build();
    }
    byte[] value = terminal.value();
    Decoded decoded = decodeValue(value, 0, terminal.typeId(), value.length, 1);
    if (decoded.consumed() != value.length) {
      throw InvalidItemException
        .builder()
        .message("Mismatch between length of encoded data and length of data")
        .build();
    }
    return decoded.value();
  }

  /**
   * Convert a DynamoDB item to a terminal map for the structured-encryption
   * pipeline (DynamoToStruct.dfy {@code ItemToStructured2}). {@code DO_NOTHING} attributes are
   * omitted — they are neither signed nor encrypted — unless they carry the
   * reserved prefix. Every other attribute (including those absent from
   * {@code actions}) becomes a terminal.
   */
  public static Map<String, Terminal> itemToStructured(
    Map<String, AttributeValue> item,
    Map<String, CryptoAction> actions
  ) {
    Map<String, Terminal> structured = new LinkedHashMap<>();
    for (Map.Entry<String, AttributeValue> entry : item.entrySet()) {
      String name = entry.getKey();
      if (
        actions.get(name) == CryptoAction.DO_NOTHING &&
        !name.startsWith(RESERVED_PREFIX)
      ) {
        continue;
      }
      structured.put(name, attributeToStructured(entry.getValue()));
    }
    return structured;
  }

  /**
   * Rebuild the DynamoDB item to store from an encrypted structured map
   * (DynamoToStruct.dfy {@code StructuredToItemEncrypt}). Each {@code ENCRYPT_AND_SIGN} attribute is
   * replaced by the encrypted terminal serialized back to an attribute; every
   * other original attribute passes through unchanged, including a reserved
   * {@code aws_dbe_*} one such as the beacon version tag {@code aws_dbe_v_1}
   * (DynamoToStruct.dfy StructuredToItemEncrypt, DB-ESDK main 2c5c6d2e); the
   * attributes the structured-encryption client added (header/footer, present
   * in {@code structured} but not in {@code original}) are serialized in.
   */
  public static Map<String, AttributeValue> structuredToItemEncrypt(
    Map<String, Terminal> structured,
    Map<String, AttributeValue> original,
    Map<String, CryptoAction> actions
  ) {
    Map<String, AttributeValue> item = convertOriginalAttributes(
      structured,
      original,
      actions,
      true
    );
    for (Map.Entry<String, Terminal> entry : structured.entrySet()) {
      if (!original.containsKey(entry.getKey())) {
        item.put(entry.getKey(), structuredToAttribute(entry.getValue()));
      }
    }
    return item;
  }

  /**
   * Rebuild the plaintext DynamoDB item from a decrypted structured map
   * (DynamoToStruct.dfy {@code StructuredToItemDecrypt}). Each {@code ENCRYPT_AND_SIGN} attribute is
   * replaced by its decrypted value; other original attributes pass through; the
   * reserved header/footer attributes are dropped (they are reserved-prefix in
   * {@code original}, and any structured entry absent from {@code original} is ignored).
   */
  public static Map<String, AttributeValue> structuredToItemDecrypt(
    Map<String, Terminal> structured,
    Map<String, AttributeValue> original,
    Map<String, CryptoAction> actions
  ) {
    return convertOriginalAttributes(structured, original, actions, false);
  }

  // For each original attribute: the decrypted/re-serialized terminal when it is
  // ENCRYPT_AND_SIGN and present in the structured map, else the original value.
  // Encrypt keeps reserved originals and decrypt drops them, as Dafny's
  // StructuredToItemEncrypt and StructuredToItemDecrypt do.
  private static Map<String, AttributeValue> convertOriginalAttributes(
    Map<String, Terminal> structured,
    Map<String, AttributeValue> original,
    Map<String, CryptoAction> actions,
    boolean keepReserved
  ) {
    Map<String, AttributeValue> item = new LinkedHashMap<>();
    for (Map.Entry<String, AttributeValue> entry : original.entrySet()) {
      String name = entry.getKey();
      if (!keepReserved && name.startsWith(RESERVED_PREFIX)) {
        continue;
      }
      if (
        structured.containsKey(name) &&
        actions.get(name) == CryptoAction.ENCRYPT_AND_SIGN
      ) {
        item.put(name, structuredToAttribute(structured.get(name)));
      } else {
        item.put(name, entry.getValue());
      }
    }
    return item;
  }

  static byte[] attributeToTypeId(AttributeValue attribute) {
    switch (attribute.type()) {
      case S:
        return STRING;
      case N:
        return NUMBER;
      case B:
        return BINARY;
      case SS:
        return STRING_SET;
      case NS:
        return NUMBER_SET;
      case BS:
        return BINARY_SET;
      case M:
        return MAP;
      case L:
        return LIST;
      case NUL:
        return NULL;
      case BOOL:
        return BOOLEAN;
      default:
        throw InvalidItemException
          .builder()
          .message("Unsupported attribute type: " + attribute.type())
          .build();
    }
  }

  private static byte[] attributeToBytes(
    AttributeValue attribute,
    boolean prefix,
    int depth
  ) {
    if (depth > MAX_STRUCTURE_DEPTH) {
      throw InvalidItemException
        .builder()
        .message(
          "Depth of attribute structure to serialize exceeds limit of " +
          MAX_STRUCTURE_DEPTH
        )
        .build();
    }
    byte[] base = valueBytes(attribute, depth);
    if (!prefix) {
      return base;
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(
      TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH + base.length
    );
    writeAll(out, attributeToTypeId(attribute));
    writeU32(out, base.length);
    writeAll(out, base);
    return out.toByteArray();
  }

  private static byte[] valueBytes(AttributeValue attribute, int depth) {
    switch (attribute.type()) {
      case S:
        return utf8(attribute.s());
      case N:
        return utf8(NumberNormalizer.normalizeNumber(attribute.n()));
      case B:
        return attribute.b().asByteArray();
      case SS:
        return stringSetToBytes(attribute.ss());
      case NS:
        return numberSetToBytes(attribute.ns());
      case BS:
        return binarySetToBytes(attribute.bs());
      case M:
        return mapToBytes(attribute.m(), depth);
      case L:
        return listToBytes(attribute.l(), depth);
      case NUL:
        return new byte[0];
      case BOOL:
        return new byte[] { (byte) (attribute.bool() ? 1 : 0) };
      default:
        throw InvalidItemException
          .builder()
          .message("Unsupported attribute type: " + attribute.type())
          .build();
    }
  }

  private static byte[] stringSetToBytes(List<String> stringSet) {
    requireUniqueStrings(stringSet, "String Set had duplicate values");
    List<String> sorted = new ArrayList<>(stringSet);
    sorted.sort(DynamoDbStructuredConverter::utf16Order);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeU32(out, sorted.size());
    for (String entry : sorted) {
      writeLengthPrefixed(out, utf8(entry));
    }
    return out.toByteArray();
  }

  private static byte[] numberSetToBytes(List<String> numberSet) {
    requireUniqueStrings(numberSet, "Number Set had duplicate values");
    List<String> normalized = new ArrayList<>(numberSet.size());
    for (String n : numberSet) {
      normalized.add(NumberNormalizer.normalizeNumber(n));
    }
    requireUniqueStrings(
      normalized,
      "Number Set had duplicate values after normalization."
    );
    normalized.sort(DynamoDbStructuredConverter::utf16Order);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeU32(out, normalized.size());
    for (String entry : normalized) {
      writeLengthPrefixed(out, utf8(entry));
    }
    return out.toByteArray();
  }

  private static byte[] binarySetToBytes(List<SdkBytes> binarySet) {
    List<byte[]> entries = new ArrayList<>(binarySet.size());
    for (SdkBytes b : binarySet) {
      entries.add(b.asByteArray());
    }
    entries.sort(UnsignedBytes::compare);
    for (int i = 1; i < entries.size(); i++) {
      if (Arrays.equals(entries.get(i - 1), entries.get(i))) {
        throw InvalidItemException
          .builder()
          .message("Binary Set had duplicate values")
          .build();
      }
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeU32(out, entries.size());
    for (byte[] entry : entries) {
      writeLengthPrefixed(out, entry);
    }
    return out.toByteArray();
  }

  private static byte[] listToBytes(List<AttributeValue> list, int depth) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeU32(out, list.size());
    for (AttributeValue entry : list) {
      writeAll(out, attributeToBytes(entry, true, depth + 1));
    }
    return out.toByteArray();
  }

  private static byte[] mapToBytes(Map<String, AttributeValue> map, int depth) {
    List<String> keys = new ArrayList<>(map.keySet());
    keys.sort(DynamoDbStructuredConverter::utf16Order);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeU32(out, keys.size());
    for (String key : keys) {
      byte[] keyBytes = utf8(key);
      if (keyBytes.length < 1 || keyBytes.length > MAX_ATTRIBUTE_NAME_LENGTH) {
        throw InvalidItemException
          .builder()
          .message("Attribute name must be between 1 and 65535 UTF-8 bytes")
          .build();
      }
      writeAll(out, STRING);
      writeU32(out, keyBytes.length);
      writeAll(out, keyBytes);
      writeAll(out, attributeToBytes(map.get(key), true, depth + 1));
    }
    return out.toByteArray();
  }

  private static final class Decoded {
    private final AttributeValue value;
    private final int consumed;

    private Decoded(AttributeValue value, int consumed) {
      this.value = value;
      this.consumed = consumed;
    }

    public AttributeValue value() {
      return value;
    }

    public int consumed() {
      return consumed;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Decoded)) {
        return false;
      }
      Decoded that = (Decoded) other;
      return Objects.equals(value, that.value) && consumed == that.consumed;
    }

    @Override
    public int hashCode() {
      return Objects.hash(value, consumed);
    }

    @Override
    public String toString() {
      return "Decoded[value=" + value + ", consumed=" + consumed + "]";
    }
  }

  private static Decoded decodeValue(
    byte[] data,
    int position,
    byte[] typeId,
    int valueLength,
    int depth
  ) {
    if (depth > MAX_STRUCTURE_DEPTH) {
      throw InvalidItemException
        .builder()
        .message(
          "Depth of attribute structure to deserialize exceeds limit of " +
          MAX_STRUCTURE_DEPTH
        )
        .build();
    }
    if (valueLength < 0 || position + valueLength > data.length) {
      throw InvalidItemException
        .builder()
        .message("Structured Data has too few bytes")
        .build();
    }
    if (Arrays.equals(typeId, NULL)) {
      if (valueLength != 0) {
        throw InvalidItemException
          .builder()
          .message("NULL type did not have length zero")
          .build();
      }
      return new Decoded(AttributeValue.fromNul(true), 0);
    }
    if (Arrays.equals(typeId, STRING)) {
      return new Decoded(
        AttributeValue.fromS(utf8Decode(data, position, valueLength)),
        valueLength
      );
    }
    if (Arrays.equals(typeId, NUMBER)) {
      return new Decoded(
        AttributeValue.fromN(utf8Decode(data, position, valueLength)),
        valueLength
      );
    }
    if (Arrays.equals(typeId, BINARY)) {
      return new Decoded(
        AttributeValue.fromB(
          SdkBytes.fromByteArray(slice(data, position, valueLength))
        ),
        valueLength
      );
    }
    if (Arrays.equals(typeId, BOOLEAN)) {
      if (valueLength != 1) {
        throw InvalidItemException
          .builder()
          .message("Boolean Structured Data has more than one byte")
          .build();
      }
      byte b = data[position];
      if (b == 0x00) {
        return new Decoded(AttributeValue.fromBool(false), 1);
      }
      if (b == 0x01) {
        return new Decoded(AttributeValue.fromBool(true), 1);
      }
      throw InvalidItemException
        .builder()
        .message("Boolean Structured Data had inappropriate value")
        .build();
    }
    if (
      Arrays.equals(typeId, STRING_SET) || Arrays.equals(typeId, NUMBER_SET)
    ) {
      return decodeStringSet(
        data,
        position,
        valueLength,
        Arrays.equals(typeId, NUMBER_SET)
      );
    }
    if (Arrays.equals(typeId, BINARY_SET)) {
      return decodeBinarySet(data, position, valueLength);
    }
    if (Arrays.equals(typeId, LIST)) {
      return decodeList(data, position, valueLength, depth);
    }
    if (Arrays.equals(typeId, MAP)) {
      return decodeMap(data, position, valueLength, depth);
    }
    throw InvalidItemException
      .builder()
      .message("Unsupported TerminalTypeId")
      .build();
  }

  private static Decoded decodeStringSet(
    byte[] data,
    int position,
    int valueLength,
    boolean number
  ) {
    int end = position + valueLength;
    int count = readCount(data, position, valueLength, "Set");
    int p = position + LENGTH_FIELD_LENGTH;
    List<String> entries = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      int entryLength = readEntryLength(data, p, end);
      p += LENGTH_FIELD_LENGTH;
      requireBytes(p, entryLength, end);
      entries.add(utf8Decode(data, p, entryLength));
      p += entryLength;
    }
    AttributeValue value = number
      ? AttributeValue.fromNs(entries)
      : AttributeValue.fromSs(entries);
    return new Decoded(value, p - position);
  }

  private static Decoded decodeBinarySet(byte[] data, int position, int valueLength) {
    int end = position + valueLength;
    int count = readCount(data, position, valueLength, "Binary Set");
    int p = position + LENGTH_FIELD_LENGTH;
    List<SdkBytes> entries = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      int entryLength = readEntryLength(data, p, end);
      p += LENGTH_FIELD_LENGTH;
      requireBytes(p, entryLength, end);
      entries.add(SdkBytes.fromByteArray(slice(data, p, entryLength)));
      p += entryLength;
    }
    return new Decoded(AttributeValue.fromBs(entries), p - position);
  }

  private static Decoded decodeList(
    byte[] data,
    int position,
    int valueLength,
    int depth
  ) {
    int end = position + valueLength;
    int count = readCount(data, position, valueLength, "List");
    int p = position + LENGTH_FIELD_LENGTH;
    List<AttributeValue> entries = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      requireBytes(p, TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH, end);
      byte[] entryTypeId = slice(data, p, TYPE_ID_LENGTH);
      int entryLength = readU32(data, p + TYPE_ID_LENGTH);
      int valuePosition = p + TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH;
      Decoded entry = decodeValue(
        data,
        valuePosition,
        entryTypeId,
        entryLength,
        depth + 1
      );
      entries.add(entry.value());
      p = valuePosition + entryLength;
    }
    return new Decoded(AttributeValue.fromL(entries), p - position);
  }

  private static Decoded decodeMap(
    byte[] data,
    int position,
    int valueLength,
    int depth
  ) {
    int end = position + valueLength;
    int count = readCount(data, position, valueLength, "Map");
    int p = position + LENGTH_FIELD_LENGTH;
    Map<String, AttributeValue> map = new LinkedHashMap<>();
    for (int i = 0; i < count; i++) {
      requireBytes(p, TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH, end);
      byte[] keyType = slice(data, p, TYPE_ID_LENGTH);
      if (!Arrays.equals(keyType, STRING)) {
        throw InvalidItemException
          .builder()
          .message("Key of Map is not String")
          .build();
      }
      int keyLength = readU32(data, p + TYPE_ID_LENGTH);
      int keyPosition = p + TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH;
      requireBytes(keyPosition, keyLength, end);
      String key = utf8Decode(data, keyPosition, keyLength);
      int valueTypePosition = keyPosition + keyLength;
      requireBytes(valueTypePosition, TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH, end);
      byte[] valueType = slice(data, valueTypePosition, TYPE_ID_LENGTH);
      int valueLengthField = readU32(data, valueTypePosition + TYPE_ID_LENGTH);
      int valuePosition = valueTypePosition + TYPE_ID_LENGTH + LENGTH_FIELD_LENGTH;
      Decoded value = decodeValue(
        data,
        valuePosition,
        valueType,
        valueLengthField,
        depth + 1
      );
      map.put(key, value.value());
      p = valuePosition + valueLengthField;
    }
    return new Decoded(AttributeValue.fromM(map), p - position);
  }

  private static int readCount(
    byte[] data,
    int position,
    int valueLength,
    String what
  ) {
    if (valueLength < LENGTH_FIELD_LENGTH) {
      throw InvalidItemException
        .builder()
        .message(what + " Structured Data has less than 4 bytes")
        .build();
    }
    return readU32(data, position);
  }

  private static int readEntryLength(byte[] data, int position, int end) {
    requireBytes(position, LENGTH_FIELD_LENGTH, end);
    return readU32(data, position);
  }

  private static void requireBytes(int position, int length, int end) {
    if (length < 0 || position + length > end) {
      throw InvalidItemException
        .builder()
        .message("Structured Data has too few bytes")
        .build();
    }
  }

  private static int readU32(byte[] data, int position) {
    int value =
      ((data[position] & 0xFF) << 24) |
      ((data[position + 1] & 0xFF) << 16) |
      ((data[position + 2] & 0xFF) << 8) |
      (data[position + 3] & 0xFF);
    if (value < 0) {
      throw InvalidItemException
        .builder()
        .message("Length was too big")
        .build();
    }
    return value;
  }

  private static void writeU32(ByteArrayOutputStream out, int n) {
    out.write((n >>> 24) & 0xFF);
    out.write((n >>> 16) & 0xFF);
    out.write((n >>> 8) & 0xFF);
    out.write(n & 0xFF);
  }

  private static void writeLengthPrefixed(
    ByteArrayOutputStream out,
    byte[] bytes
  ) {
    writeU32(out, bytes.length);
    writeAll(out, bytes);
  }

  private static void writeAll(ByteArrayOutputStream out, byte[] bytes) {
    out.write(bytes, 0, bytes.length);
  }

  private static int utf16Order(String a, String b) {
    return a.compareTo(b);
  }

  private static void requireUniqueStrings(
    List<String> values,
    String message
  ) {
    Set<String> seen = new HashSet<>();
    for (String value : values) {
      if (!seen.add(value)) {
        throw InvalidItemException
          .builder()
          .message(message)
          .build();
      }
    }
  }

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static String utf8Decode(byte[] data, int position, int length) {
    try {
      return StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(data, position, length))
        .toString();
    } catch (CharacterCodingException e) {
      throw InvalidItemException
        .builder()
        .message("Invalid UTF-8 in encoded value")
        .build();
    }
  }

  private static byte[] slice(byte[] data, int position, int length) {
    return Arrays.copyOfRange(data, position, position + length);
  }
}
