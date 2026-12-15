// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
import software.amazon.cryptography.materialproviders.internal.CanonicalEncryptionContext;
import software.amazon.cryptography.materialproviders.internal.Utf8;

//= spec/framework/structures.md#structure-1
//= type=implication
//# The encryption context is a key-value mapping of arbitrary, non-secret, UTF-8 encoded strings.
//# It is used during [encryption](../client-apis/encrypt.md) and
//# [decryption](../client-apis/decrypt.md) to provide additional authenticated data (AAD).
//
//= spec/framework/structures.md#structure-1
//= type=exception
//= reason=This is guidance on what callers store; the library cannot check it.
//# Users SHOULD use the encryption context to store:
//#
//# - Non-secret data that MUST remain associated with the [message](../data-format/message.md)
//# ciphertext.
//# - Data that is useful in logging and tracking, such as data about the file type, purpose, or
//# ownership.
//#
//# Users MUST NOT use the encryption context to store secret data.
/**
 * An encryption context: non-secret key-value pairs bound to a message as additional authenticated
 * data.
 *
 * <p>Immutable, and usable anywhere a read-only {@code Map<String, String>} is accepted; the {@code
 * Map} mutators throw {@link UnsupportedOperationException}. Iteration follows the order the
 * message format serializes in: keys sorted by their UTF-8 bytes, which can differ from {@code
 * String} order (a {@code TreeMap}) for characters outside the Basic Multilingual Plane.
 *
 * <p>Every key and value must be a well-formed UTF-16 string (no lone surrogates); building a
 * context from an invalid one throws {@link ValidationException}. Null keys or values throw {@link
 * NullPointerException}.
 */
public final class EncryptionContext extends AbstractMap<String, String> {

  private static final EncryptionContext EMPTY =
      new EncryptionContext(new TreeMap<>(Utf8.BYTE_ORDER));

  private final Map<String, String> pairs;

  private EncryptionContext(SortedMap<String, String> sorted) {
    this.pairs = Collections.unmodifiableMap(sorted);
  }

  public static EncryptionContext empty() {
    return EMPTY;
  }

  /**
   * A context holding a copy of {@code pairs}; later changes to {@code pairs} do not affect it.
   *
   * @throws ValidationException if a key or value is not well-formed UTF-16
   */
  public static EncryptionContext fromMap(Map<String, String> pairs) {
    if (pairs instanceof EncryptionContext) {
      return (EncryptionContext) pairs;
    }
    TreeMap<String, String> sorted = new TreeMap<>(Utf8.BYTE_ORDER);
    for (Map.Entry<String, String> entry : pairs.entrySet()) {
      put(sorted, entry.getKey(), entry.getValue());
    }
    return new EncryptionContext(sorted);
  }

  /**
   * The serialization a message stores and the raw keyrings bind wrapped keys to as AAD: the uint16
   * pair count, then each pair in iteration order as the uint16 length and UTF-8 bytes of the key,
   * then of the value. An empty context serializes to no bytes. A new array on every call.
   *
   * @throws ValidationException if the context has more than 65535 pairs, or a key or value longer
   *     than 65535 bytes
   */
  public byte[] serialize() {
    return CanonicalEncryptionContext.serialize(this);
  }

  /**
   * The context {@link #serialize()} wrote, read back. The keys may appear in any order; the
   * returned context, like every context, iterates them in UTF-8 byte order.
   *
   * @throws ValidationException if the bytes are truncated or have bytes left over, the pair count
   *     is zero, a key repeats, or a key or value is not well-formed UTF-8
   */
  public static EncryptionContext deserialize(byte[] serialized) {
    return CanonicalEncryptionContext.deserialize(serialized);
  }

  /** This context with {@code key} set to {@code value}. */
  public EncryptionContext with(String key, String value) {
    TreeMap<String, String> sorted = new TreeMap<>(Utf8.BYTE_ORDER);
    sorted.putAll(pairs);
    put(sorted, key, value);
    return new EncryptionContext(sorted);
  }

  @Override
  public Set<Entry<String, String>> entrySet() {
    return pairs.entrySet();
  }

  @Override
  public String get(Object key) {
    return isPossibleKey(key) ? pairs.get(key) : null;
  }

  @Override
  public boolean containsKey(Object key) {
    return isPossibleKey(key) && pairs.containsKey(key);
  }

  // The byte-order comparator cannot compare a non-string or a string with no UTF-8 form; neither
  // can be a key.
  private static boolean isPossibleKey(Object key) {
    return key instanceof String && Utf8.isEncodable((String) key);
  }

  private static void put(Map<String, String> sorted, String key, String value) {
    Objects.requireNonNull(key, "encryption context key");
    Objects.requireNonNull(value, "encryption context value");
    if (!Utf8.isEncodable(key) || !Utf8.isEncodable(value)) {
      throw new ValidationException(
          "Encryption context keys and values must be well-formed UTF-16");
    }
    sorted.put(key, value);
  }
}
