// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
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
 * <p>Immutable. Keys are in UTF-8 byte order, the order that the message format serializes them in.
 * For some characters outside the Basic Multilingual Plane this differs from {@code String} order.
 *
 * <p>Keys and values must not contain unpaired surrogate characters, which have no UTF-8 encoding.
 * Building a context from one throws {@link ValidationException}. A null key or value throws {@link
 * NullPointerException}.
 */
public final class EncryptionContext {

  private static final EncryptionContext EMPTY = new EncryptionContext(Collections.emptyMap());

  // Built in UTF-8 byte order, so lookups are hash lookups and iteration needs no comparator.
  private final Map<String, String> pairs;

  // The caller passes a map in UTF-8 byte order whose keys and values it has checked.
  EncryptionContext(Map<String, String> sortedPairs) {
    this.pairs = Collections.unmodifiableMap(sortedPairs);
  }

  /** The context with no pairs. */
  public static EncryptionContext empty() {
    return EMPTY;
  }

  /**
   * A context holding a copy of {@code pairs}; later changes to {@code pairs} do not affect it.
   *
   * @throws ValidationException if a key or value contains an unpaired surrogate character
   */
  public static EncryptionContext fromMap(Map<String, String> pairs) {
    TreeMap<String, String> sorted = new TreeMap<>(Utf8.BYTE_ORDER);
    for (Map.Entry<String, String> entry : pairs.entrySet()) {
      sorted.put(checked(entry.getKey(), "key"), checked(entry.getValue(), "value"));
    }
    return sorted.isEmpty() ? EMPTY : new EncryptionContext(new LinkedHashMap<>(sorted));
  }

  /**
   * Reads back a context that {@link #serialize()} wrote. The keys may appear in any order; the
   * returned context, like every context, keeps them in UTF-8 byte order.
   *
   * @throws ValidationException if the bytes are truncated or have bytes left over, the pair count
   *     is zero, a key repeats, or a key or value is not well-formed UTF-8
   */
  public static EncryptionContext deserialize(byte[] serialized) {
    return EncryptionContextFormat.deserialize(serialized);
  }

  /**
   * The serialization that a message stores, and that the raw keyrings bind wrapped keys to as AAD:
   * the uint16 pair count, then each pair in UTF-8 byte order as the uint16 length and UTF-8 bytes
   * of the key, then of the value. An empty context serializes to no bytes. A new array on every
   * call.
   *
   * @throws ValidationException if the context has more than 65535 pairs, or a key or value longer
   *     than 65535 bytes
   */
  public byte[] serialize() {
    return EncryptionContextFormat.serialize(this);
  }

  /**
   * A new context with {@code key} set to {@code value}; this context does not change.
   *
   * @throws ValidationException if the key or value contains an unpaired surrogate character
   */
  public EncryptionContext with(String key, String value) {
    TreeMap<String, String> sorted = new TreeMap<>(Utf8.BYTE_ORDER);
    sorted.putAll(pairs);
    sorted.put(checked(key, "key"), checked(value, "value"));
    return new EncryptionContext(new LinkedHashMap<>(sorted));
  }

  /** The value for {@code key}, or empty if the context has no such key. */
  public Optional<String> get(String key) {
    return Optional.ofNullable(pairs.get(Objects.requireNonNull(key, "key")));
  }

  public boolean containsKey(String key) {
    return pairs.containsKey(Objects.requireNonNull(key, "key"));
  }

  public int size() {
    return pairs.size();
  }

  public boolean isEmpty() {
    return pairs.isEmpty();
  }

  /** The pairs as an unmodifiable map that iterates in UTF-8 byte order. */
  public Map<String, String> asMap() {
    return pairs;
  }

  /** Equal to another context with the same pairs. */
  @Override
  public boolean equals(Object other) {
    return other instanceof EncryptionContext && pairs.equals(((EncryptionContext) other).pairs);
  }

  @Override
  public int hashCode() {
    return pairs.hashCode();
  }

  /** Lists the keys only. Values can be data that should not reach logs. */
  @Override
  public String toString() {
    return "EncryptionContext" + pairs.keySet();
  }

  private static String checked(String keyOrValue, String name) {
    Objects.requireNonNull(keyOrValue, "encryption context " + name);
    if (!Utf8.isEncodable(keyOrValue)) {
      throw new ValidationException(
          "Encryption context keys and values must not contain unpaired surrogate characters,"
              + " which have no UTF-8 encoding");
    }
    return keyOrValue;
  }
}
