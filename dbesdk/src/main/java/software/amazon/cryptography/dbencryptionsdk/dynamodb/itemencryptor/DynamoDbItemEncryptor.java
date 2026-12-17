// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ItemEncryptorConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ItemEncryptorCore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.CallerComponents;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.DefaultCmm;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * Encrypts and signs one DynamoDB item, and verifies and decrypts it, without calling DynamoDB.
 *
 * <p>Instances are immutable and safe to share across threads, provided the keyring or CMM is.
 */
public final class DynamoDbItemEncryptor {

  private final ItemEncryptorCore core;

  private DynamoDbItemEncryptor(ItemEncryptorCore core) {
    this.core = core;
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * Encrypts the schema's encryptAndSign attributes and signs every signed attribute.
   *
   * @throws software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException
   *     if the item lacks its primary key or a signAndIncludeInEncryptionContext attribute, has an
   *     attribute that the schema gives no action, or its encryption context can't be turned back
   *     into the header's selector context
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException
   *     of the failure's kind if the materials manager or encryption failed, for example a {@code
   *     ServiceException} when an AWS call the materials manager made failed
   */
  public EncryptItemResponse encryptItem(Map<String, AttributeValue> plaintextItem) {
    ItemEncryptorCore.Result result = core.encryptItem(plaintextItem);
    return new EncryptItemResponse(result.item(), result.parsedHeader());
  }

  /**
   * Verifies the item's signature and decrypts its encrypted attributes.
   *
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException
   *     if the item has no header and footer and the plaintext policy forbids reading it
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException
   *     if the item has only one of the header and footer, or a header that can't be read
   * @throws software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException
   *     if the item lacks its primary key, or its encryption context can't be turned back into the
   *     header's selector context
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException
   *     if the item, or the data key under the keyring's key, fails a cryptographic check
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException
   *     if the keyring has no key for any of the item's encrypted data keys
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException
   *     of the failure's kind for any other failure of the materials manager or decryption, for
   *     example a {@code ServiceException} when an AWS call failed
   */
  public DecryptItemResponse decryptItem(Map<String, AttributeValue> encryptedItem) {
    ItemEncryptorCore.Result result = core.decryptItem(encryptedItem);
    return new DecryptItemResponse(result.item(), result.parsedHeader());
  }

  public static final class Builder {

    private String logicalTableName;
    private ItemEncryptionSchema schema;
    private Keyring keyring;
    private CryptographicMaterialsManager cmm;
    private DbeAlgorithmSuite algorithmSuite;
    private PlaintextOverride plaintextOverride =
        PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ;

    private Builder() {}

    /** The name bound into every item's encryption; decrypting needs the same name. */
    public Builder logicalTableName(String logicalTableName) {
      this.logicalTableName = logicalTableName;
      return this;
    }

    public Builder schema(ItemEncryptionSchema schema) {
      this.schema = schema;
      return this;
    }

    /** The keyring to protect data keys with, wrapped in a default CMM. Set this or a CMM. */
    public Builder keyring(Keyring keyring) {
      this.keyring = keyring;
      return this;
    }

    /** The CMM that supplies materials. Set this or a keyring. */
    public Builder cmm(CryptographicMaterialsManager cmm) {
      this.cmm = cmm;
      return this;
    }

    /** The suite to encrypt with. When unset, the CMM's default DB-ESDK suite is used. */
    public Builder algorithmSuite(DbeAlgorithmSuite algorithmSuite) {
      this.algorithmSuite = algorithmSuite;
      return this;
    }

    public Builder plaintextOverride(PlaintextOverride plaintextOverride) {
      this.plaintextOverride = plaintextOverride;
      return this;
    }

    /**
     * Builds the {@code DynamoDbItemEncryptor}.
     *
     * @throws NullPointerException if the logical table name or schema is unset
     * @throws InvalidConfigurationException if both or neither of a keyring and a CMM are set, or
     *     the schema gives an attribute an action the item encryptor rejects
     */
    public DynamoDbItemEncryptor build() {
      Objects.requireNonNull(schema, "schema is required");
      if (keyring != null && cmm != null) {
        throw InvalidConfigurationException.builder()
            .message("Cannot provide both a keyring and a CMM")
            .build();
      }
      if (keyring == null && cmm == null) {
        throw InvalidConfigurationException.builder()
            .message("Must provide either a keyring or a CMM")
            .build();
      }
      Map<String, CryptoAction> actions = schema.attributeActionsOnEncrypt();
      ItemEncryptorConfig.Builder config =
          ItemEncryptorConfig.builder()
              .logicalTableName(logicalTableName)
              .partitionKeyName(schema.partitionKeyName())
              .attributeActionsOnEncrypt(actions)
              .allowedUnsignedAttributes(doNothingAttributes(actions))
              .plaintextOverride(plaintextOverride);
      schema.sortKeyName().ifPresent(config::sortKeyName);
      schema.doNothingPrefix().ifPresent(config::allowedUnsignedAttributePrefix);
      return new DynamoDbItemEncryptor(
          new ItemEncryptorCore(
              config.build(),
              cmm != null
                  ? CallerComponents.materialsManager(cmm)
                  : DefaultCmm.forKeyring(CallerComponents.keyring(keyring)),
              algorithmSuite));
    }

    // A schema gives DO_NOTHING only to the names passed to doNothing(...), and those are exactly
    // its allowed-unsigned attributes, because the item encryptor accepts DO_NOTHING only for
    // those.
    private static Set<String> doNothingAttributes(Map<String, CryptoAction> actions) {
      Set<String> names = new LinkedHashSet<>();
      actions.forEach(
          (name, action) -> {
            if (action == CryptoAction.DO_NOTHING) {
              names.add(name);
            }
          });
      return names;
    }
  }
}
