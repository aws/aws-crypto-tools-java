// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal.mpl;

import javax.crypto.AEADBadTagException;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;

/**
 * Tells apart the two failures the Material Providers Library (MPL) reports as one {@link
 * CryptographicException}, by its cause: a failed check of the data (a wrong key, or a changed
 * ciphertext) and a cryptographic provider that can't run an operation. StructuredEncryption and
 * the DB-ESDK report the two with different kinds.
 */
public final class MplCryptographicFailures {

  // The MPL's RSA unwrap reports a ciphertext that the key and padding don't produce with these
  // Bouncy Castle exceptions as the cause (mpl internal/primitives/Rsa.java, decrypt). Matched by
  // name, because StructuredEncryption doesn't depend on Bouncy Castle.
  private static final String INVALID_CIPHERTEXT =
      "org.bouncycastle.crypto.InvalidCipherTextException";
  private static final String DATA_LENGTH = "org.bouncycastle.crypto.DataLengthException";

  private MplCryptographicFailures() {}

  /**
   * Whether {@code failure} is a failed check of the data: it has no cause (a commitment key that
   * doesn't match), or its cause is a rejected AES-GCM tag or an RSA ciphertext that the key and
   * padding don't produce. Any other cause means the provider could not run the operation.
   */
  public static boolean isFailedCheck(CryptographicException failure) {
    Throwable cause = failure.getCause();
    return cause == null
        || cause instanceof AEADBadTagException
        || isBouncyCastleFailedCheck(cause.getClass());
  }

  private static boolean isBouncyCastleFailedCheck(Class<?> type) {
    for (Class<?> current = type; current != null; current = current.getSuperclass()) {
      if (current.getName().equals(INVALID_CIPHERTEXT) || current.getName().equals(DATA_LENGTH)) {
        return true;
      }
    }
    return false;
  }
}
