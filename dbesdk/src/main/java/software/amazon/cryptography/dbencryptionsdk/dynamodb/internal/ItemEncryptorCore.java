// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoToStruct;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoToStructException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.MplFailures;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.ParsedHeaders;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.MapStructureOutput;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.StructuredEncryptionClient;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Path;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.mpl.CmmMaterialResolver;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;

/**
 * The item encrypt and decrypt steps of Dafny's {@code DynamoDbItemEncryptor}, over a
 * configuration given as an attribute-action map. Not public API: the public entry point is
 * {@code DynamoDbItemEncryptor}; the transforms and the test server, which hold an action map,
 * use this directly.
 */
public final class ItemEncryptorCore {

  private static final int MAX_ATTRIBUTE_NAME_LENGTH = 65535;

  private static final String HEADER_FIELD = "aws_dbe_head";

  private final ItemEncryptorConfig config;
  private final DbeAlgorithmSuite algorithmSuite; // null: the CMM's default
  private final CmmMaterialResolver resolver;

  /** @param algorithmSuite the suite to encrypt with, or {@code null} for the CMM's default */
  public ItemEncryptorCore(
    ItemEncryptorConfig config,
    CryptographicMaterialsManager cmm,
    DbeAlgorithmSuite algorithmSuite
  ) {
    this.config = Objects.requireNonNull(config, "config");
    this.resolver = new CmmMaterialResolver(Objects.requireNonNull(cmm, "cmm"));
    this.algorithmSuite = algorithmSuite;
  }

  public ItemEncryptorConfig config() {
    return config;
  }

  /** An item and its header; the header is null when the item passed through as plaintext. */
  public record Result(Map<String, AttributeValue> item, ParsedHeader parsedHeader) {}

  public Map<String, AttributeValue> encrypt(Map<String, AttributeValue> plaintextItem) {
    return encryptItem(plaintextItem).item();
  }

  public Map<String, AttributeValue> decrypt(Map<String, AttributeValue> encryptedItem) {
    return decryptItem(encryptedItem).item();
  }

  public Result encryptItem(Map<String, AttributeValue> plaintextItem) {
    Objects.requireNonNull(plaintextItem, "plaintextItem");
    requireKeysPresent(plaintextItem, "Encrypt");
    requireContextAttributesPresent(plaintextItem);
    if (
      config.plaintextOverride() ==
      PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ
    ) {
      return new Result(plaintextItem, null);
    }

    Map<String, CryptoAction> actions = config.attributeActionsOnEncrypt();
    Map<String, Terminal> structured = toStructured(
      plaintextItem,
      actions
    );
    Map<String, byte[]> baseContext =
      ItemEncryptorOperations.makeEncryptionContextForEncrypt(config, structured);
    Map<String, CryptoAction> cryptoSchema =
      ItemEncryptorOperations.configToCryptoSchema(config, structured.keySet());

    MapStructureOutput encrypted;
    try {
      EncryptionMaterials materials = resolver.forEncrypt(
        cryptoItems(structured, cryptoSchema),
        baseContext,
        algorithmSuite
      );
      encrypted = StructuredEncryptionClient.encryptStructure(
        config.logicalTableName(),
        structured,
        cryptoSchema,
        materials
      );
    } catch (StructuredEncryptionException e) {
      throw MplFailures.fromStructuredEncryption(e);
    }
    requireValidAttributeNames(encrypted.structure());

    Map<String, AttributeValue> item = DynamoToStruct.structuredToItemEncrypt(
      encrypted.structure(),
      plaintextItem,
      actions
    );
    return new Result(item, parsedHeader(encrypted));
  }

  public Result decryptItem(Map<String, AttributeValue> encryptedItem) {
    Objects.requireNonNull(encryptedItem, "encryptedItem");
    requireKeysPresent(encryptedItem, "Decrypt");
    boolean allowsPlaintextRead =
      config.plaintextOverride() ==
        PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ ||
      config.plaintextOverride() ==
        PlaintextOverride.FORBID_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ;
    if (ItemEncryptorOperations.isPlaintextItem(encryptedItem)) {
      if (allowsPlaintextRead) {
        return new Result(encryptedItem, null);
      }
      throw MissingEncryptionAttributesException
        .builder()
        .message("Encrypted item missing expected header and footer attributes")
        .build();
    }

    Map<String, CryptoAction> actions = config.attributeActionsOnEncrypt();
    Map<String, Terminal> structured = toStructured(
      encryptedItem,
      actions
    );
    byte[] headerBytes = headerBytes(encryptedItem);
    Map<String, byte[]> baseContext =
      ItemEncryptorOperations.makeEncryptionContextForDecrypt(
        config,
        headerBytes[0] & 0xFF,
        structured
      );
    Map<String, AuthenticateAction> authSchema =
      ItemEncryptorOperations.configToAuthenticateSchema(config, structured.keySet());

    MapStructureOutput decrypted;
    try {
      DecryptionMaterials materials = resolver.forDecrypt(
        config.logicalTableName(),
        authItems(structured, authSchema),
        headerBytes,
        baseContext
      );
      decrypted = StructuredEncryptionClient.decryptStructure(
        config.logicalTableName(),
        structured,
        authSchema,
        materials
      );
    } catch (StructuredEncryptionException e) {
      throw MplFailures.fromStructuredEncryption(e);
    }
    requireValidAttributeNames(decrypted.structure());

    Map<String, AttributeValue> item = DynamoToStruct.structuredToItemDecrypt(
      decrypted.structure(),
      encryptedItem,
      decrypted.cryptoSchema()
    );
    return new Result(item, parsedHeader(decrypted));
  }

  // Dafny's DDB.IsValid_AttributeName, checked once StructuredEncryption returns, on encrypt and on
  // decrypt: at most 65535 UTF-16 code units, and empty is allowed. Dafny checks the crypto
  // schema's names again when it builds the header; they are a subset of these. Names nested
  // inside a map are limited in UTF-8 bytes by DynamoToStruct instead.
  private static void requireValidAttributeNames(Map<String, Terminal> structure) {
    for (String name : structure.keySet()) {
      if (name.length() > MAX_ATTRIBUTE_NAME_LENGTH) {
        throw InvalidItemException
          .builder()
          .message(
            "Attribute name must be at most " + MAX_ATTRIBUTE_NAME_LENGTH + " UTF-16 code units long."
          )
          .build();
      }
    }
  }

  // DynamoToStruct refuses an attribute value it can't serialize, for example one nested more than
  // 32 levels deep. That is a problem with the item's content, on encrypt and decrypt alike.
  private static Map<String, Terminal> toStructured(
    Map<String, AttributeValue> item,
    Map<String, CryptoAction> actions
  ) {
    try {
      return DynamoToStruct.itemToStructured(item, actions);
    } catch (DynamoToStructException e) {
      throw InvalidItemException.builder().message(e.getMessage()).cause(e).build();
    }
  }

  // Dafny builds the header after StructuredEncryption returns, so the signature-scope check and
  // the selector context conversion can fail a call whose item was already encrypted or
  // decrypted.
  private ParsedHeader parsedHeader(MapStructureOutput output) {
    for (String name : output.cryptoSchema().keySet()) {
      if (!config.inSignatureScope(name)) {
        throw InternalException
          .builder()
          .message("Received unexpected Crypto Schema: mismatch with signature scope")
          .build();
      }
    }
    return ParsedHeaders.of(
      output.parsedHeader(),
      output.cryptoSchema(),
      SelectorContext.of(output.parsedHeader().encryptionContext())
    );
  }

  // Dafny checks the primary key before anything else, plaintext policies included, so an item
  // without its key never passes through. The message lists the item's attribute names sorted.
  private void requireKeysPresent(Map<String, AttributeValue> item, String operation) {
    boolean partitionMissing = !item.containsKey(config.partitionKeyName());
    boolean sortMissing =
      config.sortKeyName() != null && !item.containsKey(config.sortKeyName());
    if (!partitionMissing && !sortMissing) {
      return;
    }
    StringBuilder message = new StringBuilder("On ").append(operation).append(" : ");
    if (partitionMissing) {
      message
        .append("Partition key '")
        .append(config.partitionKeyName())
        .append("' does not exist in item. ");
    }
    if (sortMissing) {
      message
        .append("Sort key '")
        .append(config.sortKeyName())
        .append("' does not exist in item. ");
    }
    message
      .append("Item contains these attributes : ")
      .append(item.isEmpty() ? "item is empty" : String.join(" ", new TreeSet<>(item.keySet())))
      .append('.');
    throw InvalidItemException
      .builder()
      .message(message.toString())
      .build();
  }

  // Every SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT attribute must be present, because its value is
  // bound into the encryption context. Dafny names every missing one, sorted.
  private void requireContextAttributesPresent(Map<String, AttributeValue> item) {
    TreeSet<String> missing = new TreeSet<>();
    config
      .attributeActionsOnEncrypt()
      .forEach((name, action) -> {
        if (
          action == CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT &&
          !item.containsKey(name)
        ) {
          missing.add(name);
        }
      });
    if (missing.isEmpty()) {
      return;
    }
    throw InvalidItemException
      .builder()
      .message(
        missing.size() == 1
        ? "Attribute " +
        missing.first() +
        " was configured with SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT" +
        " but was not present in item to be encrypted."
        : "These attributes were configured with SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT" +
        " but were not present in item to be encrypted." +
        String.join(",", missing)
      )
      .build();
  }

  private static byte[] headerBytes(Map<String, AttributeValue> item) {
    AttributeValue header = item.get(HEADER_FIELD);
    if (header == null || header.b() == null) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message(
          header == null
          ? "Header field, \"aws_dbe_head\", not in item."
          : "Header field, \"aws_dbe_head\", not binary"
        )
        .build();
    }
    byte[] bytes = header.b().asByteArray();
    if (bytes.length == 0) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message("Unexpected empty header field.")
        .build();
    }
    return bytes;
  }

  private static List<CryptoItem> cryptoItems(
    Map<String, Terminal> structured,
    Map<String, CryptoAction> schema
  ) {
    List<CryptoItem> items = new ArrayList<>(structured.size());
    structured.forEach((name, terminal) ->
      items.add(
        new CryptoItem(Path.ofAttribute(name), terminal, schema.get(name))
      )
    );
    return items;
  }

  private static List<AuthItem> authItems(
    Map<String, Terminal> structured,
    Map<String, AuthenticateAction> schema
  ) {
    List<AuthItem> items = new ArrayList<>(structured.size());
    structured.forEach((name, terminal) ->
      items.add(
        new AuthItem(Path.ofAttribute(name), terminal, schema.get(name))
      )
    );
    return items;
  }

}
