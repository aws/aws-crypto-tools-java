// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.structuredencryption.CryptoAction;

class ItemEncryptionSchemaTest {

  // The keys get SIGN_ONLY by default and SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT with the flag,
  // the only actions the item encryptor accepts for them (Dafny KeyActionFromVersion, checked in
  // Index.dfy DynamoDbItemEncryptor).
  @Test
  void keysTakeTheActionTheFlagSelects() {
    ItemEncryptionSchema signOnly =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .sortKeyName("sk")
            .encryptAndSign("a")
            .build();
    ItemEncryptionSchema included =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .sortKeyName("sk")
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .signAndIncludeInEncryptionContext("c")
            .build();

    Map<String, CryptoAction> expectedSignOnly = new LinkedHashMap<>();
    expectedSignOnly.put("pk", CryptoAction.SIGN_ONLY);
    expectedSignOnly.put("sk", CryptoAction.SIGN_ONLY);
    expectedSignOnly.put("a", CryptoAction.ENCRYPT_AND_SIGN);
    assertEquals(expectedSignOnly, signOnly.attributeActionsOnEncrypt());
    assertEquals(
        TestMaps.mapOf(
            "pk", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,
            "sk", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,
            "c", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT),
        included.attributeActionsOnEncrypt());
  }

  // A key named in a list keeps that action, so the item encryptor can reject it as Dafny does,
  // rather than the schema silently replacing it with the default key action.
  @Test
  void keyNamedInAListKeepsThatAction() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("pk").build();
    assertEquals(CryptoAction.ENCRYPT_AND_SIGN, schema.attributeActionsOnEncrypt().get("pk"));
  }

  // doNothing attributes get DO_NOTHING; the item encryptor makes them allowed-unsigned
  // (DynamoDbItemEncryptorTest.aDoNothingAttributeIsLeftUnsigned).
  @Test
  void doNothingAttributesGetDoNothing() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("pk")
            .doNothing("d")
            .doNothingPrefix(":")
            .build();
    assertEquals(CryptoAction.DO_NOTHING, schema.attributeActionsOnEncrypt().get("d"));
    assertEquals(":", schema.doNothingPrefix().get());
  }

  // The action map is read-only: a schema is configured only through its builder.
  @Test
  void theActionMapCannotBeChanged() {
    ItemEncryptionSchema schema = ItemEncryptionSchema.builder().partitionKeyName("pk").build();
    Map<String, CryptoAction> actions = schema.attributeActionsOnEncrypt();
    assertThrowsExactly(
        UnsupportedOperationException.class, () -> actions.put("x", CryptoAction.ENCRYPT_AND_SIGN));
    assertEquals(
        Collections.singletonMap("pk", CryptoAction.SIGN_ONLY), schema.attributeActionsOnEncrypt());
  }

  @Test
  void attributeWithTwoActionsIsRejected() {
    ItemEncryptionSchema.Builder builder =
        ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("a");
    assertThrowsExactly(InvalidConfigurationException.class, () -> builder.signOnly("b", "a"));
    // The rejected call added nothing, so "b" is still unconfigured.
    assertEquals(
        TestMaps.mapOf("pk", CryptoAction.SIGN_ONLY, "a", CryptoAction.ENCRYPT_AND_SIGN),
        builder.build().attributeActionsOnEncrypt());
  }

  // Naming an attribute twice under the same action is not a conflict.
  @Test
  void sameActionTwiceIsAccepted() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder().partitionKeyName("pk").signOnly("a").signOnly("a").build();
    assertEquals(CryptoAction.SIGN_ONLY, schema.attributeActionsOnEncrypt().get("a"));
  }

  // A built schema doesn't change when its builder is used again.
  @Test
  void reusingTheBuilderLeavesABuiltSchemaUnchanged() {
    ItemEncryptionSchema.Builder builder = ItemEncryptionSchema.builder().partitionKeyName("pk");
    ItemEncryptionSchema schema = builder.build();
    builder.signOnly("x");
    assertEquals(
        Collections.singletonMap("pk", CryptoAction.SIGN_ONLY), schema.attributeActionsOnEncrypt());
  }
}
