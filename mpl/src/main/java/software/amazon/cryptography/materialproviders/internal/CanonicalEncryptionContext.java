// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

/** The encryption context serialization of the specification, as a message stores it. */
public final class CanonicalEncryptionContext {

  // The pair count and each key and value length are written as uint16.
  private static final int UINT16_MAX = 0xFFFF;

  private CanonicalEncryptionContext() {}

  /** See {@link EncryptionContext#serialize()}. */
  public static byte[] serialize(EncryptionContext encryptionContext) {
    if (encryptionContext.size() > UINT16_MAX) {
      throw new ValidationException("Encryption context has more than 65535 pairs");
    }
    //= spec/framework/structures.md#serialization
    //# If the encryption context is empty, its serialization MUST be
    //# an empty byte sequence.
    if (encryptionContext.isEmpty()) {
      return new byte[0];
    }
    //= spec/framework/structures.md#serialization
    //# If the encryption context is not empty, its serialization MUST
    //# take the following form:
    //
    //= spec/framework/structures.md#key-value-pair-count
    //# The value of this field MUST be greater than 0.
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    // Key Value Pair Count: the number of pairs, as a uint16.
    writeUint16(out, encryptionContext.size());
    //= spec/framework/structures.md#key-value-pair-entries
    //= type=implication
    //# This sequence MUST NOT contain duplicate entries.
    //
    //= spec/framework/structures.md#key-value-pair-entries
    //= type=implication
    //# These entries MUST be sorted, by key,
    //# in ascending order according to the UTF-8 encoded binary value.
    // An EncryptionContext is a map, so its keys are unique, and it iterates in UTF-8 byte order.
    for (Map.Entry<String, String> entry : encryptionContext.entrySet()) {
      byte[] key = Utf8.encode(entry.getKey());
      byte[] value = Utf8.encode(entry.getValue());
      if (key.length > UINT16_MAX || value.length > UINT16_MAX) {
        throw new ValidationException(
            "An encryption context key or value is longer than 65535 bytes");
      }
      writeUint16(out, key.length);
      out.write(key, 0, key.length);
      writeUint16(out, value.length);
      out.write(value, 0, value.length);
    }
    return out.toByteArray();
  }

  /** See {@link EncryptionContext#deserialize(byte[])}. */
  public static EncryptionContext deserialize(byte[] serialized) {
    //= spec/framework/structures.md#serialization
    //= type=implication
    //# If the encryption context is empty, its serialization MUST be
    //# an empty byte sequence.
    if (serialized.length == 0) {
      return EncryptionContext.empty();
    }
    Reader in = new Reader(serialized);
    int count = in.uint16("pair count");
    //= spec/framework/structures.md#key-value-pair-count
    //# The value of this field MUST be greater than 0.
    if (count == 0) {
      throw new ValidationException("Serialized encryption context has a pair count of zero");
    }
    Map<String, String> pairs = new HashMap<>();
    for (int i = 0; i < count; i++) {
      String key = in.utf8("key");
      String value = in.utf8("value");
      //= spec/framework/structures.md#key-value-pair-entries
      //# This sequence MUST NOT contain duplicate entries.
      if (pairs.put(key, value) != null) {
        throw new ValidationException("Serialized encryption context repeats a key");
      }
    }
    if (in.remaining() != 0) {
      throw new ValidationException("Serialized encryption context has bytes after its last pair");
    }
    return EncryptionContext.fromMap(pairs);
  }

  /**
   * Reads the serialized form in order from the front, failing on truncation. Each read takes the
   * next bytes; its {@code nameForErrors} argument only names the field in the error message.
   */
  private static final class Reader {

    private final byte[] bytes;
    private int offset;

    Reader(byte[] bytes) {
      this.bytes = bytes;
    }

    int uint16(String nameForErrors) {
      take(2, nameForErrors);
      return ((bytes[offset - 2] & 0xFF) << 8) | (bytes[offset - 1] & 0xFF);
    }

    String utf8(String nameForErrors) {
      int length = uint16(nameForErrors + " length");
      take(length, nameForErrors);
      String text = Utf8.decode(Arrays.copyOfRange(bytes, offset - length, offset));
      if (text == null) {
        throw new ValidationException(
            "Serialized encryption context has a " + nameForErrors + " that is not UTF-8");
      }
      return text;
    }

    int remaining() {
      return bytes.length - offset;
    }

    private void take(int length, String nameForErrors) {
      if (bytes.length - offset < length) {
        throw new ValidationException(
            "Serialized encryption context is truncated: " + nameForErrors);
      }
      offset += length;
    }
  }

  private static void writeUint16(ByteArrayOutputStream out, int value) {
    out.write(value >>> 8);
    out.write(value);
  }
}
