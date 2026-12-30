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
/**
 * A data key encrypted by a keyring, in the form that a message stores. {@code toString} shows the
 * key provider ID and the lengths of the other fields, never their bytes.
 *
 * <p>A message stores the key provider ID as UTF-8, so the ID must not contain unpaired surrogate
 * characters, which have no UTF-8 encoding.
 */
public final class EncryptedDataKey {

  //= spec/framework/structures.md#structure
  //= type=implication
  //# - [Key Provider ID](#key-provider-id)
  //
  //= spec/framework/keyring-interface.md#key-provider-id
  //= type=implication
  //= reason=The ID is text with a UTF-8 form; which value it holds is the keyring's choice.
  //# The key provider ID MUST be a binary value
  //# and SHOULD be equal to a UTF-8 encoding of the key namespace.
  private final String keyProviderId;

  //= spec/framework/structures.md#structure
  //= type=implication
  //# - [Key Provider Information](#key-provider-information)
  //
  //= spec/framework/keyring-interface.md#key-provider-info
  //= type=implication
  //= reason=The info is bytes; which value it holds is the keyring's choice.
  //# The key provider info MUST be a binary value
  //# and SHOULD be equal to a UTF-8 encoding of the key name.
  private final byte[] keyProviderInfo;

  //= spec/framework/structures.md#structure
  //= type=implication
  //# - [Ciphertext](#ciphertext)
  //
  //= spec/framework/structures.md#ciphertext
  //= type=implication
  //# An opaque value from which an appropriate key provider can obtain the plaintext data key.
  //
  //= spec/framework/structures.md#structure
  //= type=implication
  //= reason=The ciphertext is opaque bytes; this type never interprets them.
  //# This specification uses the terms "encrypt" and "decrypt" for simplicity,
  //# but the actual process by which a key provider obtains the plaintext data key from the
  //# ciphertext
  //# and vice versa MAY be any reversible operation, though we expect that most will
  //# use encryption.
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

  public byte[] keyProviderInfo() {
    return keyProviderInfo.clone();
  }

  public byte[] ciphertext() {
    return ciphertext.clone();
  }

  @Override
  public boolean equals(Object other) {
    if (!(other instanceof EncryptedDataKey)) {
      return false;
    }
    EncryptedDataKey that = (EncryptedDataKey) other;
    return keyProviderId.equals(that.keyProviderId)
        && Arrays.equals(keyProviderInfo, that.keyProviderInfo)
        && Arrays.equals(ciphertext, that.ciphertext);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        keyProviderId, Arrays.hashCode(keyProviderInfo), Arrays.hashCode(ciphertext));
  }

  @Override
  public String toString() {
    return "EncryptedDataKey["
        + keyProviderId
        + ", info "
        + keyProviderInfo.length
        + " bytes, ciphertext "
        + ciphertext.length
        + " bytes]";
  }

  public static final class Builder {

    private String keyProviderId;
    private byte[] keyProviderInfo;
    private byte[] ciphertext;

    private Builder() {}

    /** The key provider ID of the keyring that wrote this key, such as {@code aws-kms}. */
    public Builder keyProviderId(String keyProviderId) {
      this.keyProviderId = Objects.requireNonNull(keyProviderId, "keyProviderId");
      return this;
    }

    /** The key provider info of the keyring that wrote this key, such as its key name. */
    public Builder keyProviderInfo(byte[] keyProviderInfo) {
      this.keyProviderInfo = Objects.requireNonNull(keyProviderInfo, "keyProviderInfo").clone();
      return this;
    }

    /** The bytes from which the keyring that wrote this key can obtain the plaintext data key. */
    public Builder ciphertext(byte[] ciphertext) {
      this.ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
      return this;
    }

    /**
     * Builds the encrypted data key.
     *
     * @throws ValidationException if a member was never set, or if the key provider ID contains an
     *     unpaired surrogate character
     */
    public EncryptedDataKey build() {
      if (keyProviderId == null) {
        throw new ValidationException("Missing value for required field `keyProviderId`");
      }
      if (keyProviderInfo == null) {
        throw new ValidationException("Missing value for required field `keyProviderInfo`");
      }
      if (ciphertext == null) {
        throw new ValidationException("Missing value for required field `ciphertext`");
      }
      if (!Utf8.isEncodable(keyProviderId)) {
        throw new ValidationException(
            "Key provider ID must not contain unpaired surrogate characters,"
                + " which have no UTF-8 encoding");
      }
      // Setters replace these arrays and never write into them, so every EncryptedDataKey built
      // from this builder can share them.
      return new EncryptedDataKey(keyProviderId, keyProviderInfo, ciphertext);
    }
  }
}
