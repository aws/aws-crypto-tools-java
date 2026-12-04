// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;

/** The default CMM the item encryptor builds around a caller's keyring, as Dafny's does. */
public final class DefaultCmm {

  private DefaultCmm() {}

  public static CryptographicMaterialsManager forKeyring(Keyring keyring) {
    return DefaultCryptographicMaterialsManager.create(keyring);
  }
}
