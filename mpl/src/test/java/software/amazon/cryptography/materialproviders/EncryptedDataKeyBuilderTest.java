// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class EncryptedDataKeyBuilderTest {

  private static final String UNPAIRED_SURROGATE =
      "Key provider ID must not contain unpaired surrogate characters, which have no UTF-8 encoding";

  private static EncryptedDataKey.Builder complete() {
    return EncryptedDataKey.builder()
        .keyProviderId("aws-kms")
        .keyProviderInfo(new byte[] {1})
        .ciphertext(new byte[] {2});
  }

  @Test
  void buildsAndCopiesIn() {
    byte[] info = {1, 2};
    byte[] ciphertext = {3};
    EncryptedDataKey.Builder builder =
        EncryptedDataKey.builder().keyProviderId("p").keyProviderInfo(info).ciphertext(ciphertext);
    info[0] = 9;
    ciphertext[0] = 9;
    EncryptedDataKey edk = builder.build();
    assertEquals("p", edk.keyProviderId());
    assertArrayEquals(new byte[] {1, 2}, edk.keyProviderInfo());
    assertArrayEquals(new byte[] {3}, edk.ciphertext());
    assertEquals(edk, builder.build());
  }

  @Test
  void copiesOut() {
    EncryptedDataKey edk = complete().build();
    edk.keyProviderInfo()[0] = 9;
    edk.ciphertext()[0] = 9;
    assertArrayEquals(new byte[] {1}, edk.keyProviderInfo());
    assertArrayEquals(new byte[] {2}, edk.ciphertext());
  }

  @Test
  void equalsComparesEveryField() {
    EncryptedDataKey edk = complete().build();
    assertEquals(edk, complete().build());
    assertEquals(edk.hashCode(), complete().build().hashCode());
    // Different keys can share a hash code, but these must not: the hash reads the ciphertext.
    assertNotEquals(edk.hashCode(), complete().ciphertext(new byte[] {9}).build().hashCode());
    assertNotEquals(edk, complete().keyProviderId("raw").build());
    assertNotEquals(edk, complete().keyProviderInfo(new byte[] {9}).build());
    assertNotEquals(edk, complete().ciphertext(new byte[] {9}).build());
    assertNotEquals(edk, "not a key");
  }

  @Test
  void toStringShowsTheProviderIdAndLengthsOnly() {
    EncryptedDataKey edk =
        complete().keyProviderInfo(new byte[] {7, 7}).ciphertext(new byte[3]).build();
    assertEquals("EncryptedDataKey[aws-kms, info 2 bytes, ciphertext 3 bytes]", edk.toString());
  }

  @Test
  void theLastProviderIdSetWins() {
    byte[] id = "aws-kms-\u00e9".getBytes(StandardCharsets.UTF_8);
    assertEquals("aws-kms-\u00e9", complete().keyProviderIdUtf8(id).build().keyProviderId());
    assertEquals(
        "raw", complete().keyProviderIdUtf8(id).keyProviderId("raw").build().keyProviderId());
    EncryptedDataKey.Builder builder = complete().keyProviderIdUtf8(id);
    id[0] = 'X';
    assertEquals("aws-kms-\u00e9", builder.build().keyProviderId());
  }

  @Test
  void keyProviderIdUtf8IsANewArrayOnEveryCall() {
    EncryptedDataKey edk = complete().keyProviderId("\u00e9\ud83d\ude00").build();
    byte[] expected = "\u00e9\ud83d\ude00".getBytes(StandardCharsets.UTF_8);
    assertArrayEquals(expected, edk.keyProviderIdUtf8());
    edk.keyProviderIdUtf8()[0] = 0;
    assertArrayEquals(expected, edk.keyProviderIdUtf8());
  }

  // An unpaired surrogate has no UTF-8 form, so no message could store the ID.
  @Test
  void rejectsAProviderIdWithAnUnpairedSurrogate() {
    for (String id : new String[] {"a\ud800", "\udc00", "\ud83d"}) {
      assertMessage(UNPAIRED_SURROGATE, complete().keyProviderId(id));
    }
  }

  @Test
  void rejectsMembersThatWereNeverSet() {
    assertMessage(
        "Missing value for required field `keyProviderId`",
        EncryptedDataKey.builder().keyProviderInfo(new byte[0]).ciphertext(new byte[0]));
    assertMessage(
        "Missing value for required field `keyProviderInfo`",
        EncryptedDataKey.builder().keyProviderId("p").ciphertext(new byte[0]));
    assertMessage(
        "Missing value for required field `ciphertext`",
        EncryptedDataKey.builder().keyProviderId("p").keyProviderInfo(new byte[0]));
  }

  @Test
  void rejectsProviderIdBytesThatAreNotUtf8() {
    assertMessage(
        "Key provider ID bytes are not well-formed UTF-8",
        complete().keyProviderIdUtf8(new byte[] {(byte) 0xC0, (byte) 0x80}));
  }

  @Test
  void settersRejectNull() {
    EncryptedDataKey.Builder builder = EncryptedDataKey.builder();
    assertThrows(NullPointerException.class, () -> builder.keyProviderId(null));
    assertThrows(NullPointerException.class, () -> builder.keyProviderIdUtf8(null));
    assertThrows(NullPointerException.class, () -> builder.keyProviderInfo(null));
    assertThrows(NullPointerException.class, () -> builder.ciphertext(null));
  }

  private static void assertMessage(String message, EncryptedDataKey.Builder builder) {
    assertEquals(message, assertThrows(ValidationException.class, builder::build).getMessage());
  }
}
