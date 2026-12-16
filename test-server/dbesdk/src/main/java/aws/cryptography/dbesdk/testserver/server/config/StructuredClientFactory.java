// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.config;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.registry.NativeStructuredClient;
import aws.cryptography.dbesdk.testserver.server.registry.StructuredClient;
import java.nio.ByteBuffer;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;

/**
 * Translates a validated {@link DBEClientConfig} into a {@link StructuredClient}
 * backed by a real {@link StructuredEncryption} client plus the {@code CMM} the
 * config's keyring (or CMM) builds. The keyring / CMM construction is reused
 * verbatim from {@link ItemEncryptorFactory}, so a structured client and an item
 * encryptor built from the same config share identical materials. A keyring-only
 * config is wrapped in a Default CMM, since Encrypt/DecryptStructure take a CMM
 * (not a keyring) per operation.
 */
public final class StructuredClientFactory {

  private final ItemEncryptorFactory keyrings;

  public StructuredClientFactory(ItemEncryptorFactory keyrings) {
    this.keyrings = keyrings;
  }

  public StructuredClient create(DBEClientConfig config) {
    return new NativeStructuredClient(
      config.getKeyring() != null
        ? DefaultCryptographicMaterialsManager.create(keyrings.buildKeyring(config.getKeyring()))
        : keyrings.buildCmm(config.getCmm())
    );
  }

  /**
   * Resolve the Crypto Action for each terminal of an Auth List from the
   * serialized header bytes. This is a pure function of the header's Crypto
   * Legend and needs no CMM, so it runs on the native pipeline directly. A
   * failure is wrapped as {@link DbesdkClientException}.
   */
  public List<CryptoItem> resolveAuthActions(
    String tableName,
    List<AuthItem> authActions,
    ByteBuffer headerBytes
  ) throws DbesdkClientException {
    byte[] header = new byte[headerBytes.remaining()];
    headerBytes.duplicate().get(header);
    return NativeStructuredClient.resolveAuthActions(
      tableName,
      authActions,
      header
    );
  }
}
