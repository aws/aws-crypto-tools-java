// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.config;

import aws.cryptography.dbesdk.testserver.server.model.AwsKmsDiscoveryKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsHierarchicalKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsMrkDiscoveryKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsMrkKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsMrkMultiKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsMultiKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsRsaKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.CachingCmmConfig;
import aws.cryptography.dbesdk.testserver.server.model.CryptographicMaterialsManager;
import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.model.DdbKeyBranchKeyIdSupplier;
import aws.cryptography.dbesdk.testserver.server.model.DefaultCmmConfig;
import aws.cryptography.dbesdk.testserver.server.model.Keyring;
import aws.cryptography.dbesdk.testserver.server.model.KmsRsaEncryptionAlgorithm;
import aws.cryptography.dbesdk.testserver.server.model.MultiKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.RawAesKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.RawRsaKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.RequiredEncryptionContextCmmConfig;
import aws.cryptography.dbesdk.testserver.server.registry.DbesdkClient;
import aws.cryptography.dbesdk.testserver.server.registry.NativeItemEncryptorClient;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.EncryptionAlgorithmSpec;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemBranchKeyIdSupplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.cmm.RequiredEncryptionContextCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsDiscoveryKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkDiscoveryKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsRsaKeyring;
import software.amazon.cryptography.materialproviders.keyrings.DiscoveryFilter;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.PaddingScheme;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawRsaKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * Translates a validated {@link DBEClientConfig} into a
 * {@link NativeItemEncryptorClient} backed by the native (non-Dafny)
 * DynamoDbItemEncryptor core, plus a keyring (or CMM) from the Material
 * Providers Library. The tagged-union keyring / CMM shapes are walked
 * recursively — a Default/RequiredEncryptionContext CMM, and a Multi keyring
 * whose children are themselves keyrings — mirroring the model's recursive
 * variants. A configured keyring is wrapped in a default CMM (as the Dafny item
 * encryptor does); a configured CMM is used directly.
 *
 * <p>This factory assumes the config has already passed {@link ConfigValidator}
 * (exactly one variant member set at each polymorphic node, exactly one of
 * {@code keyring} or {@code cmm}). Any failure to build a real client — an
 * unsupported variant on this pass, or an input the material providers / DBE
 * reject — is surfaced as a thrown exception; the {@code CreateClient} handler
 * maps that to a {@code GenericServerError} and leaves the registry unchanged.
 *
 * <p>Scope: the offline-capable variants (Raw AES, Raw RSA, Multi keyring, the
 * Default / RequiredEncryptionContext CMMs) are fully wired. All six AWS KMS
 * keyring variants are fully wired too; the KMS client is built eagerly but is
 * NOT invoked at construction, so {@code CreateClient} stays offline —
 * real KMS calls happen on {@code EncryptItem}/{@code DecryptItem}. The single
 * exception is {@code AwsKmsRsa} without an inline public key, which fetches
 * the public key once via {@code kms:GetPublicKey} at construction. The
 * Caching CMM remains unwired and causes a construction failure if requested.
 */
public final class ItemEncryptorFactory {

  // Every attribute with this prefix is unsigned in Dafny and in the item encryptor.
  private static final String DBE_RESERVED_PREFIX = "aws_dbe_";

  /**
   * Build a configured DBE item encryptor client from the modeled config.
   *
   * @throws RuntimeException if a real client cannot be constructed; the caller
   *     maps this to a {@code GenericServerError}.
   */
  public DbesdkClient create(DBEClientConfig config) {
    DynamoDbItemEncryptor.Builder encryptor = DynamoDbItemEncryptor
      .builder()
      .logicalTableName(config.getLogicalTableName())
      .schema(schema(config));
    if (config.getPlaintextOverride() != null) {
      encryptor.plaintextOverride(plaintextOverride(config));
    }
    if (config.getAlgorithmSuiteId() != null) {
      encryptor.algorithmSuite(DbeAlgorithmSuite.valueOf(config.getAlgorithmSuiteId().getValue()));
    }
    // Exactly one of keyring / cmm is set (validated upstream).
    if (config.getKeyring() != null) {
      encryptor.keyring(buildKeyring(config.getKeyring()));
    } else {
      encryptor.cmm(buildCmm(config.getCmm()));
    }
    return new NativeItemEncryptorClient(encryptor.build());
  }

  /**
   * The public table configuration for the modeled config, including its beacons, so a transforms
   * client applies the same settings as an item encryptor built by {@link #create}.
   */
  public DynamoDbTableEncryptionConfig tableConfig(String tableName, DBEClientConfig config) {
    DynamoDbTableEncryptionConfig.Builder table = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(tableName)
      .logicalTableName(config.getLogicalTableName())
      .schema(schema(config));
    if (config.getPlaintextOverride() != null) {
      table.plaintextOverride(plaintextOverride(config));
    }
    if (config.getAlgorithmSuiteId() != null) {
      table.algorithmSuite(DbeAlgorithmSuite.valueOf(config.getAlgorithmSuiteId().getValue()));
    }
    if (config.getKeyring() != null) {
      table.keyring(buildKeyring(config.getKeyring()));
    } else {
      table.cmm(buildCmm(config.getCmm()));
    }
    if (config.getSearch() != null) {
      table.beaconConfig(BeaconConfigFactory.create(config.getSearch()));
    }
    return table.build();
  }

  private static software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride plaintextOverride(
    DBEClientConfig config
  ) {
    return software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride.valueOf(
      config.getPlaintextOverride().getValue()
    );
  }

  /**
   * The public schema for Dafny's item encryptor configuration. Each attribute action maps to the
   * builder method of that action, and each allowed-unsigned attribute to {@code doNothing}: Dafny
   * gives an unlisted allowed-unsigned attribute DO_NOTHING when an item carries it, so an item
   * encrypts and decrypts the same way under both.
   *
   * <p>The schema can't express three Dafny configurations, and the factory rejects all three. Dafny
   * rejects the last two too, because the schema always gives the primary keys an action and always
   * allows its DO_NOTHING attributes unsigned:
   * <ul>
   *   <li>An allowed-unsigned name starting with {@code aws-crypto-}, which the native library
   *       deliberately doesn't support, though Dafny accepts it there (it checks the reserved
   *       prefixes only on the attribute-action keys): {@code doNothing} puts the name in the
   *       action map, so the item encryptor rejects it as reserved. An {@code aws_dbe_} name is left
   *       out instead: both Dafny and the item encryptor already treat that prefix as unsigned.
   *   <li>A primary key with no attribute action.
   *   <li>A DO_NOTHING attribute that is neither allowed unsigned nor under the unsigned prefix.
   * </ul>
   *
   * @throws IllegalArgumentException for a primary key with no attribute action, or a DO_NOTHING
   *     attribute that is neither allowed unsigned nor under the unsigned prefix
   */
  static ItemEncryptionSchema schema(DBEClientConfig config) {
    Map<
      String,
      software.amazon.cryptography.structuredencryption.CryptoAction
    > actions = toNativeCryptoActions(config.getAttributeActionsOnEncrypt());
    requireKeyAction(actions, config.getPartitionKeyName(), "Partition");
    if (config.getSortKeyName() != null) {
      requireKeyAction(actions, config.getSortKeyName(), "Sort");
    }
    List<String> allowedUnsigned = config.hasAllowedUnsignedAttributes()
      ? config.getAllowedUnsignedAttributes()
      : List.of();
    String prefix = config.getAllowedUnsignedAttributePrefix();

    ItemEncryptionSchema.Builder schema = ItemEncryptionSchema
      .builder()
      .partitionKeyName(config.getPartitionKeyName());
    if (config.getSortKeyName() != null) {
      schema.sortKeyName(config.getSortKeyName());
    }
    actions.forEach((name, action) -> {
      switch (action) {
        case ENCRYPT_AND_SIGN -> schema.encryptAndSign(name);
        case SIGN_ONLY -> schema.signOnly(name);
        case SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT -> schema.signAndIncludeInEncryptionContext(name);
        case DO_NOTHING -> {
          if (!allowedUnsigned.contains(name) && (prefix == null || !name.startsWith(prefix))) {
            throw new IllegalArgumentException(
              "Attribute " +
              name +
              " is configured as DO_NOTHING but it is not in allowedUnsignedAttributes and does" +
              " not begin with the allowedUnsignedAttributePrefix; ItemEncryptionSchema can't" +
              " express this configuration."
            );
          }
          schema.doNothing(name);
        }
      }
    });
    // An allowed-unsigned attribute with another action is rejected here by the schema builder.
    for (String name : allowedUnsigned) {
      if (!name.startsWith(DBE_RESERVED_PREFIX)) {
        schema.doNothing(name);
      }
    }
    if (prefix != null) {
      schema.doNothingPrefix(prefix);
    }
    return schema.build();
  }

  private static void requireKeyAction(
    Map<String, software.amazon.cryptography.structuredencryption.CryptoAction> actions,
    String keyName,
    String label
  ) {
    if (!actions.containsKey(keyName)) {
      throw new IllegalArgumentException(
        label +
        " key " +
        keyName +
        " has no attribute action; ItemEncryptionSchema can't express this configuration."
      );
    }
  }

  /** Maps the modeled {@code Map<String, CryptoAction>} onto the native crypto-action enum. */
  private static Map<
    String,
    software.amazon.cryptography.structuredencryption.CryptoAction
  > toNativeCryptoActions(
    Map<
      String,
      aws.cryptography.dbesdk.testserver.server.model.CryptoAction
    > modeled
  ) {
    Map<
      String,
      software.amazon.cryptography.structuredencryption.CryptoAction
    > out = new HashMap<>(modeled.size());
    modeled.forEach((name, action) ->
      out.put(
        name,
        software.amazon.cryptography.structuredencryption.CryptoAction.valueOf(
          action.getValue()
        )
      )
    );
    return out;
  }

  /**
   * Build a Material Providers CMM from the modeled config. Public so the
   * transforms client factory can reuse the exact same recursive
   * keyring/CMM construction as the item encryptor.
   */
  public software.amazon.cryptography.materialproviders.CryptographicMaterialsManager buildCmm(
    CryptographicMaterialsManager cmm
  ) {
    DefaultCmmConfig defaultCmm = cmm.getDefault();
    RequiredEncryptionContextCmmConfig requiredEncryptionContext =
      cmm.getRequiredEncryptionContext();
    CachingCmmConfig caching = cmm.getCaching();

    if (defaultCmm != null) {
      return DefaultCryptographicMaterialsManager.create(
        buildKeyring(defaultCmm.getKeyring())
      );
    }
    if (requiredEncryptionContext != null) {
      return RequiredEncryptionContextCryptographicMaterialsManager
        .builder()
        .underlyingCmm(buildCmm(requiredEncryptionContext.getUnderlyingCMM()))
        .requiredEncryptionContextKeys(requiredEncryptionContext.getRequiredEncryptionContextKeys())
        .build();
    }
    if (caching != null) {
      throw new UnsupportedOperationException(
        "Caching CMM is not wired in this pass of the DB-ESDK TestServer"
      );
    }
    throw new IllegalArgumentException(
      "CryptographicMaterialsManager had no variant member set"
    );
  }

  /**
   * Build a Material Providers keyring from the modeled config. Public so the
   * transforms client factory can reuse the exact same recursive keyring
   * construction as the item encryptor.
   */
  public software.amazon.cryptography.materialproviders.Keyring buildKeyring(Keyring keyring) {
    RawAesKeyringConfig rawAes = keyring.getRawAes();
    RawRsaKeyringConfig rawRsa = keyring.getRawRsa();
    MultiKeyringConfig multi = keyring.getMulti();
    AwsKmsKeyringConfig awsKms = keyring.getAwsKms();
    AwsKmsMrkKeyringConfig awsKmsMrk = keyring.getAwsKmsMrk();
    AwsKmsMultiKeyringConfig awsKmsMulti = keyring.getAwsKmsMultiKeyring();
    AwsKmsMrkMultiKeyringConfig awsKmsMrkMulti =
      keyring.getAwsKmsMrkMultiKeyring();
    AwsKmsRsaKeyringConfig awsKmsRsa = keyring.getAwsKmsRsa();
    AwsKmsDiscoveryKeyringConfig awsKmsDiscovery = keyring.getAwsKmsDiscovery();
    AwsKmsMrkDiscoveryKeyringConfig awsKmsMrkDiscovery =
      keyring.getAwsKmsMrkDiscovery();
    AwsKmsHierarchicalKeyringConfig awsKmsHierarchical =
      keyring.getAwsKmsHierarchical();

    if (rawAes != null) {
      return RawAesKeyring
        .builder()
        .keyNamespace(rawAes.getKeyNamespace())
        .keyName(rawAes.getKeyName())
        .wrappingKey(bytes(rawAes.getWrappingKey()))
        .wrappingAlg(AesWrappingAlg.valueOf(rawAes.getWrappingAlg().getValue()))
        .build();
    }
    if (rawRsa != null) {
      RawRsaKeyring.Builder builder = RawRsaKeyring
        .builder()
        .keyNamespace(rawRsa.getKeyNamespace())
        .keyName(rawRsa.getKeyName())
        .paddingScheme(PaddingScheme.valueOf(rawRsa.getPaddingScheme().getValue()));
      if (rawRsa.getPublicKey() != null) {
        builder.publicKey(bytes(rawRsa.getPublicKey()));
      }
      if (rawRsa.getPrivateKey() != null) {
        builder.privateKey(bytes(rawRsa.getPrivateKey()));
      }
      return builder.build();
    }
    if (multi != null) {
      MultiKeyring.Builder builder = MultiKeyring.builder();
      if (multi.getGenerator() != null) {
        builder.generator(buildKeyring(multi.getGenerator()));
      }
      List<software.amazon.cryptography.materialproviders.Keyring> children =
        new ArrayList<>();
      for (Keyring child : multi.getChildKeyrings()) {
        children.add(buildKeyring(child));
      }
      return builder.childKeyrings(children).build();
    }
    if (awsKms != null) {
      // Single symmetric KMS key -> the single-key KMS keyring. The KMS client is
      // built eagerly; no network call happens until Encrypt/Decrypt.
      AwsKmsKeyring.Builder builder = AwsKmsKeyring
        .builder()
        .kmsKeyId(awsKms.getKmsKeyId())
        .kmsClient(kmsClientForKey(awsKms.getKmsKeyId()));
      if (awsKms.hasGrantTokens() && !awsKms.getGrantTokens().isEmpty()) {
        builder.grantTokens(awsKms.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsMrk != null) {
      AwsKmsMrkKeyring.Builder builder = AwsKmsMrkKeyring
        .builder()
        .kmsKeyId(awsKmsMrk.getKmsKeyId())
        .kmsClient(kmsClientForKey(awsKmsMrk.getKmsKeyId()));
      if (awsKmsMrk.hasGrantTokens() && !awsKmsMrk.getGrantTokens().isEmpty()) {
        builder.grantTokens(awsKmsMrk.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsMulti != null) {
      AwsKmsMultiKeyring.Builder builder = AwsKmsMultiKeyring.builder();
      if (awsKmsMulti.getGenerator() != null) {
        builder.generator(awsKmsMulti.getGenerator());
      }
      if (awsKmsMulti.hasKmsKeyIds()) {
        builder.kmsKeyIds(awsKmsMulti.getKmsKeyIds());
      }
      if (awsKmsMulti.hasGrantTokens() && !awsKmsMulti.getGrantTokens().isEmpty()) {
        builder.grantTokens(awsKmsMulti.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsMrkMulti != null) {
      // The MRK-aware form matches multi-region keys across regions on decrypt.
      AwsKmsMrkMultiKeyring.Builder builder = AwsKmsMrkMultiKeyring.builder();
      if (awsKmsMrkMulti.getGenerator() != null) {
        builder.generator(awsKmsMrkMulti.getGenerator());
      }
      if (awsKmsMrkMulti.hasKmsKeyIds()) {
        builder.kmsKeyIds(awsKmsMrkMulti.getKmsKeyIds());
      }
      if (
        awsKmsMrkMulti.hasGrantTokens() &&
        !awsKmsMrkMulti.getGrantTokens().isEmpty()
      ) {
        builder.grantTokens(awsKmsMrkMulti.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsRsa != null) {
      return buildAwsKmsRsaKeyring(awsKmsRsa);
    }
    if (awsKmsDiscovery != null) {
      AwsKmsDiscoveryKeyring.Builder builder = AwsKmsDiscoveryKeyring
        .builder()
        .kmsClient(kmsClient());
      if (awsKmsDiscovery.getDiscoveryFilter() != null) {
        builder.discoveryFilter(discoveryFilter(awsKmsDiscovery.getDiscoveryFilter()));
      }
      if (
        awsKmsDiscovery.hasGrantTokens() &&
        !awsKmsDiscovery.getGrantTokens().isEmpty()
      ) {
        builder.grantTokens(awsKmsDiscovery.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsMrkDiscovery != null) {
      // Decrypt-only, normalized to the configured region, so it can decrypt a
      // multi-region key written in another region.
      AwsKmsMrkDiscoveryKeyring.Builder builder = AwsKmsMrkDiscoveryKeyring
        .builder()
        .kmsClient(
          KmsClient.builder().region(Region.of(awsKmsMrkDiscovery.getRegion())).build()
        )
        .region(awsKmsMrkDiscovery.getRegion());
      if (awsKmsMrkDiscovery.getDiscoveryFilter() != null) {
        builder.discoveryFilter(discoveryFilter(awsKmsMrkDiscovery.getDiscoveryFilter()));
      }
      if (
        awsKmsMrkDiscovery.hasGrantTokens() &&
        !awsKmsMrkDiscovery.getGrantTokens().isEmpty()
      ) {
        builder.grantTokens(awsKmsMrkDiscovery.getGrantTokens());
      }
      return builder.build();
    }
    if (awsKmsHierarchical != null) {
      // The key store's clients are built without a network call; branch keys are
      // read from DynamoDB and unwrapped with KMS only on Encrypt/Decrypt.
      DynamoDbKeyStore keyStore = DynamoDbKeyStore
        .builder()
        .ddbTableName(awsKmsHierarchical.getKeyStoreTableName())
        .logicalKeyStoreName(awsKmsHierarchical.getLogicalKeyStoreName())
        .kmsConfiguration(KmsConfiguration.kmsKeyArn(awsKmsHierarchical.getKmsKeyArn()))
        .ddbClient(DynamoDbClient.builder().region(Region.of(resolveRegion())).build())
        .kmsClient(kmsClient())
        .build();
      AwsKmsHierarchicalKeyring.Builder builder = AwsKmsHierarchicalKeyring
        .builder()
        .keyStore(keyStore)
        .ttl(Duration.ofSeconds(awsKmsHierarchical.getTtlSeconds()));
      // The commons model documents that a request sets exactly one of the two; a request that
      // sets both or neither fails in the keyring's build().
      DdbKeyBranchKeyIdSupplier supplier = awsKmsHierarchical.getBranchKeyIdSupplier();
      if (supplier != null) {
        builder.branchKeyIdSupplier(routingSupplier(supplier));
      } else {
        builder.branchKeyId(awsKmsHierarchical.getBranchKeyId());
      }
      return builder.build();
    }
    throw new IllegalArgumentException("Keyring had no variant member set");
  }

  /**
   * A supplier that reads the String value of {@code routeAttribute} from the item's key and maps
   * it through {@code routes}, as the Dafny Java server's {@code buildBranchKeyIdSupplier} does for the modeled {@code
   * DdbKeyBranchKeyIdSupplier}. A
   * missing or non-String route attribute, or a value with no route, fails the item.
   */
  private static ItemBranchKeyIdSupplier routingSupplier(DdbKeyBranchKeyIdSupplier config) {
    String routeAttribute = config.getRouteAttribute();
    Map<String, String> routes = Map.copyOf(config.getRoutes());
    return request -> {
      AttributeValue route = request.attributes().get(routeAttribute);
      if (route == null || route.s() == null) {
        throw new IllegalArgumentException(
          "DdbKeyBranchKeyIdSupplier: route attribute '" + routeAttribute
            + "' is absent from the DynamoDB key or is not a String value");
      }
      String branchKeyId = routes.get(route.s());
      if (branchKeyId == null) {
        throw new IllegalArgumentException(
          "DdbKeyBranchKeyIdSupplier: no route mapping for value '" + route.s()
            + "' of route attribute '" + routeAttribute + "'");
      }
      return branchKeyId;
    };
  }

  /**
   * Build the AWS KMS RSA keyring. The keyring needs the RSA public key (for
   * encrypt), the KMS key id/ARN and a KMS client (for decrypt, which calls
   * {@code kms:Decrypt}), and an RSAES-OAEP encryption algorithm.
   *
   * <p>If the modeled config carries {@code publicKey}, construction stays offline.
   * Otherwise the factory fetches it once via {@code kms:GetPublicKey}, a network
   * call the design permits at {@code CreateClient} time.
   */
  private static software.amazon.cryptography.materialproviders.Keyring buildAwsKmsRsaKeyring(
    AwsKmsRsaKeyringConfig config
  ) {
    KmsClient kmsClient = kmsClientForKey(config.getKmsKeyId());
    ByteBuffer publicKey = config.getPublicKey();
    if (publicKey == null) {
      publicKey =
        kmsClient
          .getPublicKey(
            GetPublicKeyRequest.builder().keyId(config.getKmsKeyId()).build()
          )
          .publicKey()
          .asByteBuffer();
    }
    // The keyring takes the public key as PEM, but KMS GetPublicKey returns DER.
    AwsKmsRsaKeyring.Builder builder = AwsKmsRsaKeyring
      .builder()
      .kmsKeyId(config.getKmsKeyId())
      .publicKey(toPublicKeyPem(publicKey))
      .encryptionAlgorithm(toEncryptionAlgorithmSpec(config.getEncryptionAlgorithm()))
      .kmsClient(kmsClient);
    if (config.hasGrantTokens() && !config.getGrantTokens().isEmpty()) {
      builder.grantTokens(config.getGrantTokens());
    }
    return builder.build();
  }

  /**
   * An RSA public key as PEM. KMS {@code GetPublicKey} returns DER (X.509
   * {@code SubjectPublicKeyInfo}); this base64-wraps it in a
   * {@code -----BEGIN PUBLIC KEY-----} block. Input that is already PEM is
   * returned unchanged, so a caller-supplied PEM public key works too.
   */
  private static byte[] toPublicKeyPem(ByteBuffer publicKey) {
    byte[] bytes = bytes(publicKey);
    String head = new String(
      bytes,
      0,
      Math.min(bytes.length, 11),
      StandardCharsets.US_ASCII
    );
    if (head.startsWith("-----BEGIN")) {
      return bytes;
    }
    String base64 = Base64.getEncoder().encodeToString(bytes);
    StringBuilder pem = new StringBuilder("-----BEGIN PUBLIC KEY-----\n");
    for (int i = 0; i < base64.length(); i += 64) {
      pem.append(base64, i, Math.min(i + 64, base64.length())).append('\n');
    }
    pem.append("-----END PUBLIC KEY-----\n");
    return pem.toString().getBytes(StandardCharsets.US_ASCII);
  }

  private static DiscoveryFilter discoveryFilter(
    aws.cryptography.dbesdk.testserver.server.model.DiscoveryFilter modeled
  ) {
    return DiscoveryFilter.of(modeled.getAccountIds(), modeled.getPartition());
  }

  private static byte[] bytes(ByteBuffer buffer) {
    byte[] out = new byte[buffer.remaining()];
    buffer.duplicate().get(out);
    return out;
  }

  /**
   * Construct an AWS KMS client. Building the client performs no network call;
   * the region is resolved from the ambient AWS region provider chain (the
   * {@code AWS_REGION} / configured region the online KMS Tests supply). Key-ARN
   * based keyrings encode their own region, but the client is supplied so
   * discovery (which has no key ARN) and RSA (GetPublicKey) can reach KMS.
   */
  private static KmsClient kmsClient() {
    // Resolve the region explicitly with a safe default so the KMS client
    // never fails region resolution when the ambient provider chain is empty
    // (e.g. a nested server JVM that did not inherit AWS_REGION). The ambient
    // AWS_REGION / aws.region still takes precedence; us-west-2 (where the
    // KMS_Test_Resources live) is the fallback.
    return KmsClient.builder().region(Region.of(resolveRegion())).build();
  }

  /**
   * A KMS client in the key's own region. KMS rejects an ARN whose region
   * differs from the client's region ("Invalid arn &lt;region&gt;"), so a
   * us-east-1 key needs a us-east-1 client even when the ambient region is
   * us-west-2. Falls back to {@link #resolveRegion()} for a bare key id or
   * alias that carries no region.
   */
  private static KmsClient kmsClientForKey(String kmsKeyId) {
    return KmsClient
      .builder()
      .region(Region.of(regionForKey(kmsKeyId)))
      .build();
  }

  private static String regionForKey(String kmsKeyId) {
    if (kmsKeyId != null && kmsKeyId.startsWith("arn:")) {
      String[] parts = kmsKeyId.split(":");
      if (parts.length > 3 && !isBlank(parts[3])) {
        return parts[3];
      }
    }
    return resolveRegion();
  }

  /**
   * @return the AWS region for the KMS client: {@code aws.region} system
   *     property, then {@code AWS_REGION} / {@code AWS_DEFAULT_REGION}
   *     environment, then the {@code us-west-2} default.
   */
  private static String resolveRegion() {
    String region = System.getProperty("aws.region");
    if (isBlank(region)) {
      region = System.getenv("AWS_REGION");
    }
    if (isBlank(region)) {
      region = System.getenv("AWS_DEFAULT_REGION");
    }
    return isBlank(region) ? "us-west-2" : region.trim();
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }

  private static EncryptionAlgorithmSpec toEncryptionAlgorithmSpec(
    KmsRsaEncryptionAlgorithm algorithm
  ) {
    if (algorithm == null) {
      throw new IllegalArgumentException(
        "AwsKmsRsa keyring requires an encryptionAlgorithm (RSAES_OAEP_SHA_1 " +
        "or RSAES_OAEP_SHA_256)"
      );
    }
    return switch (algorithm.getValue()) {
      case "RSAES_OAEP_SHA_1" -> EncryptionAlgorithmSpec.RSAES_OAEP_SHA_1;
      case "RSAES_OAEP_SHA_256" -> EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256;
      default -> throw new IllegalArgumentException(
        "Unknown KMS RSA encryption algorithm: " + algorithm.getValue()
      );
    };
  }
}
