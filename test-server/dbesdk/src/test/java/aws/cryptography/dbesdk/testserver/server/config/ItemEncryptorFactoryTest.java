// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import aws.cryptography.dbesdk.testserver.server.model.AesWrappingAlg;
import aws.cryptography.dbesdk.testserver.server.model.AwsKmsHierarchicalKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.CryptoAction;
import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.model.DdbKeyBranchKeyIdSupplier;
import aws.cryptography.dbesdk.testserver.server.model.Keyring;
import aws.cryptography.dbesdk.testserver.server.model.RawAesKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.registry.DbesdkClient;
import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BranchKeyIdRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemBranchKeyIdSupplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;

class ItemEncryptorFactoryTest {

  private static DBEClientConfig config(Map<String, CryptoAction> actions) {
    return DBEClientConfig
      .builder()
      .logicalTableName("t")
      .partitionKeyName("pk")
      .attributeActionsOnEncrypt(actions)
      .build();
  }

  private static DBEClientConfig withAllowedUnsigned(List<String> allowedUnsigned) {
    return config(Map.of("pk", CryptoAction.SIGN_ONLY, "secret", CryptoAction.ENCRYPT_AND_SIGN))
      .toBuilder()
      .keyring(
        Keyring
          .builder()
          .rawAes(
            RawAesKeyringConfig
              .builder()
              .keyNamespace("namespace")
              .keyName("name")
              .wrappingKey(ByteBuffer.wrap(new byte[32]))
              .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
              .build()
          )
          .build()
      )
      .allowedUnsignedAttributes(allowedUnsigned)
      .build();
  }

  // A hierarchical keyring configured with a branchKeyIdSupplier routes each item by the String
  // value of routeAttribute in its key, as the Dafny Java server's buildBranchKeyIdSupplier does,
  // and fails for a value with no route.
  @Test
  void aHierarchicalKeyringWithASupplierRoutesByTheKeyAttribute() {
    Keyring modeled = Keyring
      .builder()
      .awsKmsHierarchical(
        AwsKmsHierarchicalKeyringConfig
          .builder()
          .branchKeyIdSupplier(
            DdbKeyBranchKeyIdSupplier
              .builder()
              .routeAttribute("pk")
              .routes(Map.of("route-A", "branch-A", "route-B", "branch-B"))
              .build()
          )
          .keyStoreTableName("table")
          .logicalKeyStoreName("table")
          .kmsKeyArn("arn:aws:kms:us-west-2:111122223333:key/example")
          .ttlSeconds(60)
          .build()
      )
      .build();

    AwsKmsHierarchicalKeyring keyring =
      (AwsKmsHierarchicalKeyring) new ItemEncryptorFactory().buildKeyring(modeled);
    ItemBranchKeyIdSupplier supplier =
      (ItemBranchKeyIdSupplier) keyring.branchKeyIdSupplier().orElseThrow();

    assertEquals("branch-A", supplier.getBranchKeyId(request("route-A")));
    assertEquals("branch-B", supplier.getBranchKeyId(request("route-B")));
    assertThrowsExactly(IllegalArgumentException.class, () -> supplier.getBranchKeyId(request("route-C")));
    BranchKeyIdRequest numberKey =
      BranchKeyIdRequest.builder().attributes(Map.of("pk", AttributeValue.fromN("1"))).build();
    assertThrowsExactly(IllegalArgumentException.class, () -> supplier.getBranchKeyId(numberKey));
    BranchKeyIdRequest noKey =
      BranchKeyIdRequest.builder().attributes(Map.of("sk", AttributeValue.fromS("route-A"))).build();
    assertThrowsExactly(IllegalArgumentException.class, () -> supplier.getBranchKeyId(noKey));
  }

  private static BranchKeyIdRequest request(String partitionKey) {
    return BranchKeyIdRequest.builder().attributes(Map.of("pk", AttributeValue.fromS(partitionKey))).build();
  }

  // Dafny gives an unlisted allowed-unsigned attribute DO_NOTHING: an item carrying it encrypts
  // with that attribute unchanged, and decrypts with it unchanged after it is modified.
  @Test
  void anAllowedUnsignedAttributeWithoutAnActionIsLeftUnsigned() throws Exception {
    DbesdkClient client = new ItemEncryptorFactory()
      .create(withAllowedUnsigned(List.of("optional")));
    Map<String, AttributeValue> item = Map.of(
      "pk", AttributeValue.fromS("k"),
      "secret", AttributeValue.fromS("s"),
      "optional", AttributeValue.fromS("before")
    );

    Map<String, AttributeValue> encrypted = new HashMap<>(client.encryptItem(item));
    assertNotNull(encrypted.get("secret").b(), "secret is encrypted");
    assertEquals(AttributeValue.fromS("before"), encrypted.get("optional"));
    encrypted.put("optional", AttributeValue.fromS("after"));

    Map<String, AttributeValue> decrypted = client.decryptItem(encrypted);
    assertEquals(AttributeValue.fromS("s"), decrypted.get("secret"));
    assertEquals(AttributeValue.fromS("after"), decrypted.get("optional"));
  }

  // Dafny checks the reserved prefixes only on attribute-action keys, so it accepts an
  // aws_dbe_ name in allowedUnsignedAttributes, and that prefix is unsigned anyway: an item
  // carrying the attribute still decrypts after it changes. Decrypt drops reserved attributes, as
  // Dafny's StructuredToItemDecrypt does.
  @Test
  void anAllowedUnsignedNameWithTheDbeReservedPrefixIsAccepted() throws Exception {
    DbesdkClient client = new ItemEncryptorFactory()
      .create(withAllowedUnsigned(List.of("aws_dbe_extra")));
    Map<String, AttributeValue> encrypted = new HashMap<>(
      client.encryptItem(
        Map.of(
          "pk", AttributeValue.fromS("k"),
          "secret", AttributeValue.fromS("s"),
          "aws_dbe_extra", AttributeValue.fromS("before")
        )
      )
    );
    encrypted.put("aws_dbe_extra", AttributeValue.fromS("after"));

    Map<String, AttributeValue> decrypted = client.decryptItem(encrypted);
    assertEquals(AttributeValue.fromS("s"), decrypted.get("secret"));
    assertFalse(decrypted.containsKey("aws_dbe_extra"));
  }

  // Dafny accepts an aws-crypto- name in allowedUnsignedAttributes; the native library deliberately
  // reserves that prefix everywhere, so the factory's configuration is rejected when built.
  @Test
  void anAllowedUnsignedNameWithTheAwsCryptoPrefixIsRejected() {
    DBEClientConfig config = withAllowedUnsigned(List.of("aws-crypto-extra"));

    InvalidConfigurationException e = assertThrowsExactly(
      InvalidConfigurationException.class,
      () -> new ItemEncryptorFactory().create(config)
    );
    assertTrue(e.getMessage().contains("aws-crypto-extra is reserved"), e.getMessage());
  }

  // The two Dafny configurations the public schema can't express are rejected by the factory.
  @Test
  void aPrimaryKeyWithoutAnActionIsRejected() {
    DBEClientConfig config = config(Map.of("enc", CryptoAction.ENCRYPT_AND_SIGN));

    IllegalArgumentException e = assertThrowsExactly(
      IllegalArgumentException.class,
      () -> ItemEncryptorFactory.schema(config)
    );
    assertTrue(e.getMessage().contains("Partition key pk has no attribute action"), e.getMessage());
  }

  @Test
  void aDoNothingAttributeThatIsNotAllowedUnsignedIsRejected() {
    DBEClientConfig config = config(
      Map.of("pk", CryptoAction.SIGN_ONLY, "plain", CryptoAction.DO_NOTHING)
    );

    IllegalArgumentException e = assertThrowsExactly(
      IllegalArgumentException.class,
      () -> ItemEncryptorFactory.schema(config)
    );
    assertTrue(e.getMessage().contains("plain is configured as DO_NOTHING"), e.getMessage());
  }
}
