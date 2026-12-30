// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class EncryptedDataKeyTest {

  private static EncryptedDataKey.Builder complete() {
    return EncryptedDataKey.builder()
        .keyProviderId("aws-kms")
        .keyProviderInfo(new byte[] {1})
        .ciphertext(new byte[] {2});
  }

  @Test
  void copiesArraysIn() {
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
  }

  @Test
  void copiesArraysOut() {
    EncryptedDataKey edk = complete().build();
    edk.keyProviderInfo()[0] = 9;
    edk.ciphertext()[0] = 9;
    assertArrayEquals(new byte[] {1}, edk.keyProviderInfo());
    assertArrayEquals(new byte[] {2}, edk.ciphertext());
  }

  @Test
  void acceptsEmptyInfoAndCiphertext() {
    EncryptedDataKey edk =
        EncryptedDataKey.builder()
            .keyProviderId("p")
            .keyProviderInfo(new byte[0])
            .ciphertext(new byte[0])
            .build();
    assertArrayEquals(new byte[0], edk.keyProviderInfo());
    assertArrayEquals(new byte[0], edk.ciphertext());
  }

  @Test
  void aKeyKeepsItsBytesWhenItsBuilderIsReused() {
    EncryptedDataKey.Builder builder = complete();
    EncryptedDataKey first = builder.build();
    builder.keyProviderInfo(new byte[] {8}).ciphertext(new byte[] {9});
    assertArrayEquals(new byte[] {1}, first.keyProviderInfo());
    assertArrayEquals(new byte[] {2}, first.ciphertext());
  }

  @Test
  void aBuilderBuildsEqualKeysAndRecoversAfterAFailedBuild() {
    EncryptedDataKey.Builder builder = complete();
    assertEquals(builder.build(), builder.build());
    EncryptedDataKey.Builder failing = complete().keyProviderId("\ud800");
    assertThrows(ValidationException.class, failing::build);
    assertEquals(complete().build(), failing.keyProviderId("aws-kms").build());
  }

  @Test
  void equalsAndHashCodeReadEveryField() {
    EncryptedDataKey edk = complete().build();
    assertEquals(edk, complete().build());
    assertEquals(edk.hashCode(), complete().build().hashCode());
    assertNotEquals(edk, "not a key");
    assertNotEquals(edk, null);
    EncryptedDataKey[] oneFieldChanged = {
      complete().keyProviderId("raw").build(),
      complete().keyProviderInfo(new byte[] {9}).build(),
      complete().ciphertext(new byte[] {9}).build()
    };
    for (EncryptedDataKey other : oneFieldChanged) {
      assertNotEquals(edk, other, other.toString());
      // Unequal keys may share a hash code, but these must not: the hash reads every field.
      assertNotEquals(edk.hashCode(), other.hashCode(), other.toString());
    }
  }

  @Test
  void toStringShowsTheProviderIdAndLengthsOnly() {
    EncryptedDataKey edk =
        complete().keyProviderInfo(new byte[] {7, 7}).ciphertext(new byte[3]).build();
    assertEquals("EncryptedDataKey[aws-kms, info 2 bytes, ciphertext 3 bytes]", edk.toString());
  }

  @Test
  void rejectsAProviderIdWithAnUnpairedSurrogate() {
    for (String id : new String[] {"a\ud800", "\udc00b"}) {
      assertMessage(
          "Key provider ID must not contain unpaired surrogate characters,"
              + " which have no UTF-8 encoding",
          complete().keyProviderId(id));
    }
  }

  @Test
  void acceptsAProviderIdWithASurrogatePair() {
    assertEquals(
        "p\ud83d\ude00", complete().keyProviderId("p\ud83d\ude00").build().keyProviderId());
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
  void settersRejectNull() {
    EncryptedDataKey.Builder builder = EncryptedDataKey.builder();
    assertThrows(NullPointerException.class, () -> builder.keyProviderId(null));
    assertThrows(NullPointerException.class, () -> builder.keyProviderInfo(null));
    assertThrows(NullPointerException.class, () -> builder.ciphertext(null));
  }

  private static void assertMessage(String message, EncryptedDataKey.Builder builder) {
    assertEquals(message, assertThrows(ValidationException.class, builder::build).getMessage());
  }
}
