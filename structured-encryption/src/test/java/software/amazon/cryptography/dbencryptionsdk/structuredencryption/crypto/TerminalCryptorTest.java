// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto.FieldKeyDerivation.FieldKey;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Path;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

class TerminalCryptorTest {

  private static final FieldKey FIELD_KEY = new FieldKey(
    sequence(32),
    sequence(12)
  );
  private static final byte[] AAD = CanonicalPath.canonicalPath(
    "table",
    Path.ofAttribute("attr")
  );
  private static final byte[] STRING_TYPE_ID = { 0x00, 0x01 };
  // AES rejects a 7-byte key, so the cipher fails before it reads any data.
  private static final FieldKey SHORT_KEY = new FieldKey(sequence(7), sequence(12));

  @Test
  void roundTripRecoversTypeIdAndValue() {
    Terminal plaintext = new Terminal(
      "hello".getBytes(StandardCharsets.UTF_8),
      STRING_TYPE_ID
    );

    Terminal decrypted = TerminalCryptor.decrypt(
      FIELD_KEY,
      AAD,
      TerminalCryptor.encrypt(FIELD_KEY, AAD, plaintext)
    );

    assertArrayEquals(plaintext.typeId(), decrypted.typeId());
    assertArrayEquals(plaintext.value(), decrypted.value());
  }

  @Test
  void encryptSetsBytesTypeIdAndSerializes() {
    Terminal plaintext = new Terminal(
      "hello".getBytes(StandardCharsets.UTF_8),
      STRING_TYPE_ID
    );

    Terminal encrypted = TerminalCryptor.encrypt(FIELD_KEY, AAD, plaintext);

    assertArrayEquals(
      new byte[] { (byte) 0xFF, (byte) 0xFF },
      encrypted.typeId()
    );
    assertArrayEquals(
      STRING_TYPE_ID,
      Arrays.copyOfRange(encrypted.value(), 0, 2)
    );
    assertEquals(2 + plaintext.value().length + 16, encrypted.value().length);
  }

  @Test
  void decryptRejectsTooShortValue() {
    Terminal tooShort = new Terminal(
      new byte[17],
      new byte[] { (byte) 0xFF, (byte) 0xFF }
    );

    VerificationFailedException thrown = assertThrows(
      VerificationFailedException.class,
      () -> TerminalCryptor.decrypt(FIELD_KEY, AAD, tooShort)
    );
    assertEquals("cipherTxt too short.", thrown.getMessage());
  }

  @Test
  void aCipherFailureOnEncryptCopiesTheJceMessage() {
    Terminal plaintext = new Terminal("hello".getBytes(StandardCharsets.UTF_8), STRING_TYPE_ID);

    SecurityProviderException thrown = assertThrowsExactly(
      SecurityProviderException.class,
      () -> TerminalCryptor.encrypt(SHORT_KEY, AAD, plaintext)
    );

    InvalidKeyException jce = assertInstanceOf(InvalidKeyException.class, thrown.getCause());
    assertEquals(jce.getMessage(), thrown.getMessage());
  }

  @Test
  void aCipherFailureOnDecryptCopiesTheJceMessage() {
    Terminal encrypted = TerminalCryptor.encrypt(
      FIELD_KEY,
      AAD,
      new Terminal("hello".getBytes(StandardCharsets.UTF_8), STRING_TYPE_ID)
    );

    SecurityProviderException thrown = assertThrowsExactly(
      SecurityProviderException.class,
      () -> TerminalCryptor.decrypt(SHORT_KEY, AAD, encrypted)
    );

    InvalidKeyException jce = assertInstanceOf(InvalidKeyException.class, thrown.getCause());
    assertEquals(jce.getMessage(), thrown.getMessage());
  }

  @Test
  void decryptRejectsTamperedCiphertext() {
    Terminal encrypted = TerminalCryptor.encrypt(
      FIELD_KEY,
      AAD,
      new Terminal("hello".getBytes(StandardCharsets.UTF_8), STRING_TYPE_ID)
    );
    byte[] tampered = encrypted.value().clone();
    tampered[tampered.length - 1] ^= 0x01;

    VerificationFailedException thrown = assertThrows(
      VerificationFailedException.class,
      () ->
        TerminalCryptor.decrypt(
          FIELD_KEY,
          AAD,
          new Terminal(tampered, encrypted.typeId())
        )
    );
    assertInstanceOf(AEADBadTagException.class, thrown.getCause());
  }

  @Test
  void decryptRejectsWrongCanonicalPathAad() {
    Terminal encrypted = TerminalCryptor.encrypt(
      FIELD_KEY,
      AAD,
      new Terminal("hello".getBytes(StandardCharsets.UTF_8), STRING_TYPE_ID)
    );
    byte[] wrongAad = CanonicalPath.canonicalPath(
      "table",
      Path.ofAttribute("other")
    );

    VerificationFailedException thrown = assertThrows(
      VerificationFailedException.class,
      () -> TerminalCryptor.decrypt(FIELD_KEY, wrongAad, encrypted)
    );
    assertInstanceOf(AEADBadTagException.class, thrown.getCause());
  }

  private static byte[] sequence(int length) {
    byte[] out = new byte[length];
    for (int i = 0; i < length; i++) {
      out[i] = (byte) i;
    }
    return out;
  }
}
