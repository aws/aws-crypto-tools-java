// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import java.util.Arrays;
import java.util.Objects;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
import software.amazon.cryptography.materialproviders.internal.Utf8;

//= spec/framework/structures.md#structure
//= type=implication
//# An encrypted data key is comprised of the following fields:
//#
//# - [Key Provider ID](#key-provider-id)
//# - [Key Provider Information](#key-provider-information)
//# - [Ciphertext](#ciphertext)
//
//= spec/framework/structures.md#structure
//= type=exception
//= reason=The keyring chooses how the ciphertext relates to the data key; this type does not.
//# This specification uses the terms "encrypt" and "decrypt" for simplicity,
//# but the actual process by which a key provider obtains the plaintext data key from the
//# ciphertext
//# and vice versa MAY be any reversible operation, though we expect that most will use encryption.
//
//= spec/framework/structures.md#ciphertext
//= type=exception
//= reason=Only built-in keyrings can be held to this; a custom keyring may write any ciphertext.
//# Some key provider MUST be capable of deterministically obtaining the plaintext key from the
//# ciphertext.
/**
 * A data key that one keyring encrypted, as a message stores it. Immutable; {@code equals} compares
 * all three fields, and {@code toString} shows the key provider ID and the field lengths only.
 */
public final class EncryptedDataKey {

  private final String keyProviderId;
  private final byte[] keyProviderInfo;
  private final byte[] ciphertext;

  private EncryptedDataKey(String keyProviderId, byte[] keyProviderInfo, byte[] ciphertext) {
    this.keyProviderId = keyProviderId;
    this.keyProviderInfo = keyProviderInfo;
    this.ciphertext = ciphertext;
  }

  public static Builder builder() {
    return new Builder();
  }

  public String keyProviderId() {
    return keyProviderId;
  }

  /**
   * {@link #keyProviderId()} as the UTF-8 bytes that a message stores; a new array on every call.
   */
  public byte[] keyProviderIdUtf8() {
    return Utf8.encode(keyProviderId);
  }

  /** A new copy on every call. */
  public byte[] keyProviderInfo() {
    return keyProviderInfo.clone();
  }

  /** A new copy on every call. */
  public byte[] ciphertext() {
    return ciphertext.clone();
  }

  @Override
  public boolean equals(Object other) {
    if (!(other instanceof EncryptedDataKey)) {
      return false;
    }
    EncryptedDataKey that = (EncryptedDataKey) other;
    return (keyProviderId.equals(that.keyProviderId)
        && Arrays.equals(keyProviderInfo, that.keyProviderInfo)
        && Arrays.equals(ciphertext, that.ciphertext));
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        keyProviderId, Arrays.hashCode(keyProviderInfo), Arrays.hashCode(ciphertext));
  }

  @Override
  public String toString() {
    return ("EncryptedDataKey["
        + keyProviderId
        + ", info "
        + keyProviderInfo.length
        + " bytes, ciphertext "
        + ciphertext.length
        + " bytes]");
  }

  /**
   * Not thread-safe. Requires a key provider ID, key provider info and ciphertext, and copies each
   * array that it is given.
   */
  public static final class Builder {

    private String keyProviderId;
    private byte[] keyProviderIdUtf8;
    private byte[] keyProviderInfo;
    private byte[] ciphertext;

    private Builder() {}

    /** The key provider ID of the keyring that wrote this key, such as {@code aws-kms}. */
    public Builder keyProviderId(String keyProviderId) {
      this.keyProviderId = Objects.requireNonNull(keyProviderId, "keyProviderId");
      this.keyProviderIdUtf8 = null;
      return this;
    }

    /**
     * The key provider ID as the UTF-8 bytes that a message stores. Whichever of this and {@link
     * #keyProviderId(String)} is called last sets the ID.
     */
    public Builder keyProviderIdUtf8(byte[] keyProviderIdUtf8) {
      this.keyProviderIdUtf8 =
          Objects.requireNonNull(keyProviderIdUtf8, "keyProviderIdUtf8").clone();
      this.keyProviderId = null;
      return this;
    }

    public Builder keyProviderInfo(byte[] keyProviderInfo) {
      this.keyProviderInfo = Objects.requireNonNull(keyProviderInfo, "keyProviderInfo").clone();
      return this;
    }

    public Builder ciphertext(byte[] ciphertext) {
      this.ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
      return this;
    }

    /**
     * Builds the encrypted data key.
     *
     * @throws ValidationException if a member was never set, if the key provider ID contains an
     *     unpaired surrogate character, or if the bytes given to {@link #keyProviderIdUtf8(byte[])}
     *     are not well-formed UTF-8
     */
    public EncryptedDataKey build() {
      String id = keyProviderId;
      if (keyProviderIdUtf8 != null) {
        id = Utf8.decode(keyProviderIdUtf8);
        if (id == null) {
          throw new ValidationException("Key provider ID bytes are not well-formed UTF-8");
        }
      }
      if (id == null) {
        throw new ValidationException("Missing value for required field `keyProviderId`");
      }
      if (keyProviderInfo == null) {
        throw new ValidationException("Missing value for required field `keyProviderInfo`");
      }
      if (ciphertext == null) {
        throw new ValidationException("Missing value for required field `ciphertext`");
      }
      if (!Utf8.isEncodable(id)) {
        throw new ValidationException(
            "Key provider ID must not contain unpaired surrogate characters, which have no UTF-8 encoding");
      }
      // The setters copied the arrays and nothing changes them, so the key can share them.
      return new EncryptedDataKey(id, keyProviderInfo, ciphertext);
    }
  }
}
