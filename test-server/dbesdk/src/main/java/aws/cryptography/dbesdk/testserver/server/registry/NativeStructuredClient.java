// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.registry;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.StructuredEncryptionClient;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Path;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.mpl.CmmMaterialResolver;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;

/**
 * A {@link StructuredClient} backed by the native (non-Dafny) StructuredEncryption
 * pipeline. This class ports the outer layer of the Dafny
 * {@code Encrypt/DecryptPathStructure} operations that touches the material
 * providers; the crypto itself runs in {@link StructuredEncryptionClient}, which
 * stays MPL-free, and the CMM-to-materials resolution runs in
 * {@link CmmMaterialResolver} (shared with the item-encryptor seam). Called
 * directly, StructuredEncryption has no item base context, so it passes an empty
 * base context to the resolver.
 *
 * <p>Every failure is wrapped in {@link DbesdkClientException} so the operation
 * wrapper surfaces it as {@code DBESDKClientError} with the message unmodified.
 */
public final class NativeStructuredClient implements StructuredClient {

  private static final String HEADER_FIELD = "aws_dbe_head";

  private final CmmMaterialResolver resolver;

  public NativeStructuredClient(CryptographicMaterialsManager cmm) {
    this.resolver = new CmmMaterialResolver(cmm);
  }

  @Override
  public Map<String, Terminal> encryptStructure(
    String tableName,
    Map<String, Terminal> plaintextStructure,
    Map<String, CryptoAction> cryptoSchema
  ) throws DbesdkClientException {
    try {
      EncryptionMaterials materials = resolver.forEncrypt(
        itemsForMaterials(plaintextStructure, cryptoSchema),
        Map.of(),
        null
      );
      return StructuredEncryptionClient
        .encryptStructure(tableName, plaintextStructure, cryptoSchema, materials)
        .structure();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  @Override
  public Map<String, Terminal> decryptStructure(
    String tableName,
    Map<String, Terminal> encryptedStructure,
    Map<String, AuthenticateAction> authenticateSchema
  ) throws DbesdkClientException {
    try {
      DecryptionMaterials materials = resolver.forDecrypt(
        tableName,
        authItems(encryptedStructure, authenticateSchema),
        requireHeaderField(encryptedStructure).value(),
        Map.of()
      );
      return StructuredEncryptionClient
        .decryptStructure(tableName, encryptedStructure, authenticateSchema, materials)
        .structure();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  @Override
  public List<CryptoItem> encryptPathStructure(
    String tableName,
    List<CryptoItem> plaintextStructure
  ) throws DbesdkClientException {
    try {
      EncryptionMaterials materials = resolver.forEncrypt(
        plaintextStructure,
        Map.of(),
        null
      );
      return StructuredEncryptionClient
        .encryptPathStructure(tableName, plaintextStructure, materials)
        .structure();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  @Override
  public List<CryptoItem> decryptPathStructure(
    String tableName,
    List<AuthItem> encryptedStructure
  ) throws DbesdkClientException {
    try {
      DecryptionMaterials materials = resolver.forDecrypt(
        tableName,
        encryptedStructure,
        headerBytesFromAuth(encryptedStructure),
        Map.of()
      );
      return StructuredEncryptionClient
        .decryptPathStructure(tableName, encryptedStructure, materials)
        .structure();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  /** Resolve each Auth List item's Crypto Action from a serialized header. No CMM, no crypto. */
  public static List<CryptoItem> resolveAuthActions(
    String tableName,
    List<AuthItem> authActions,
    byte[] headerBytes
  ) throws DbesdkClientException {
    try {
      return StructuredEncryptionClient.resolveAuthActions(tableName, authActions, headerBytes);
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  // Items paired only where a plaintext field also has a Crypto Action, for materials
  // resolution (field count/size and V2 context). Any key mismatch is reported by the
  // map operation itself, so mismatched keys are skipped here.
  private static List<CryptoItem> itemsForMaterials(
    Map<String, Terminal> plaintext,
    Map<String, CryptoAction> schema
  ) {
    List<CryptoItem> items = new ArrayList<>();
    plaintext.forEach((key, terminal) -> {
      CryptoAction action = schema.get(key);
      if (action != null) {
        items.add(new CryptoItem(Path.ofAttribute(key), terminal, action));
      }
    });
    return items;
  }

  private static List<AuthItem> authItems(
    Map<String, Terminal> encryptedStructure,
    Map<String, AuthenticateAction> authenticateSchema
  ) {
    List<AuthItem> items = new ArrayList<>();
    encryptedStructure.forEach((key, terminal) -> {
      AuthenticateAction action = authenticateSchema.get(key);
      if (action != null) {
        items.add(new AuthItem(Path.ofAttribute(key), terminal, action));
      }
    });
    return items;
  }

  private static byte[] headerBytesFromAuth(List<AuthItem> authItems) {
    for (AuthItem item : authItems) {
      if (item.key().segments().equals(List.of(HEADER_FIELD))) {
        return item.data().value();
      }
    }
    throw MalformedHeaderOrFooterException
      .builder()
      .message("Structured data is missing the required header field.")
      .build();
  }

  private static Terminal requireHeaderField(Map<String, Terminal> encryptedStructure) {
    Terminal header = encryptedStructure.get(HEADER_FIELD);
    if (header == null) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message("Structured data is missing the required header field.")
        .build();
    }
    return header;
  }
}
