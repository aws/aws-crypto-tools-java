// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal.primitives;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.keyrings.PaddingScheme;

// A ciphertext the key and padding don't produce is a failed check, whether its padding is wrong or
// it is longer
// than the modulus.
class RsaDecryptFailureTest {

  private static final byte[][] KEYS = RsaKeyGeneration.generateKeyPair(2048);

  @Test
  void aCiphertextTheKeyDidNotProduceFailsVerification() {
    byte[] wrongPadding = new byte[256];
    wrongPadding[1] = 1;
    CryptographicException padding =
        assertThrowsExactly(
            CryptographicException.class,
            () -> Rsa.decrypt(PaddingScheme.OAEP_SHA256_MGF1, KEYS[1], wrongPadding));
    assertInstanceOf(InvalidCipherTextException.class, padding.getCause());
    CryptographicException tooLong =
        assertThrowsExactly(
            CryptographicException.class,
            () -> Rsa.decrypt(PaddingScheme.OAEP_SHA256_MGF1, KEYS[1], new byte[300]));
    assertInstanceOf(DataLengthException.class, tooLong.getCause());
  }
}
