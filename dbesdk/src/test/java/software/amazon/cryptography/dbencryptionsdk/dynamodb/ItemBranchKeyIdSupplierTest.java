// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.GetBranchKeyIdRequest;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

// The hierarchical keyring calls the MPL method with the item's encryption context; these tests
// call it with the context a real encryption produced, so they don't need a key store.
class ItemBranchKeyIdSupplierTest {

  private static EncryptionContext contextOf(
      ItemEncryptionSchema schema, Map<String, AttributeValue> item) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("orders")
        .schema(schema)
        .keyring(
            RawAesKeyring.builder()
                .keyNamespace("ns")
                .keyName("name")
                .wrappingKey(new byte[32])
                .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                .build())
        .build()
        .encryptItem(item)
        .parsedHeader()
        .get()
        .encryptionContext();
  }

  private static BranchKeyIdRequest seenBy(EncryptionContext context) {
    AtomicReference<BranchKeyIdRequest> seen = new AtomicReference<>();
    ItemBranchKeyIdSupplier supplier =
        request -> {
          seen.set(request);
          return "branch-key";
        };
    String id =
        supplier
            .getBranchKeyId(GetBranchKeyIdRequest.builder().encryptionContext(context).build())
            .branchKeyId();
    assertEquals("branch-key", id);
    return seen.get();
  }

  // A version 1 context carries only the primary key.
  @Test
  void keyOnlyContextGivesTheKey() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("tenant")
            .sortKeyName("id")
            .encryptAndSign("secret")
            .build();
    BranchKeyIdRequest request =
        seenBy(
            contextOf(
                schema,
                TestMaps.mapOf(
                    "tenant", AttributeValue.fromS("t1"),
                    "id", AttributeValue.fromN("5"),
                    "secret", AttributeValue.fromS("x"))));
    assertEquals(
        TestMaps.mapOf("tenant", AttributeValue.fromS("t1"), "id", AttributeValue.fromN("5")),
        request.attributes());
  }

  // A version 2 context also names the table and keys, as Dafny's ddbKey does.
  @Test
  void includedAttributesArriveWithTheTableAndKeyNames() {
    ItemEncryptionSchema schema =
        ItemEncryptionSchema.builder()
            .partitionKeyName("tenant")
            .sortKeyName("id")
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .signAndIncludeInEncryptionContext("region")
            .build();
    BranchKeyIdRequest request =
        seenBy(
            contextOf(
                schema,
                TestMaps.mapOf(
                    "tenant", AttributeValue.fromS("t1"),
                    "id", AttributeValue.fromN("5"),
                    "region", AttributeValue.fromS("eu"))));
    assertEquals(
        TestMaps.mapOf(
            "tenant", AttributeValue.fromS("t1"),
            "id", AttributeValue.fromN("5"),
            "region", AttributeValue.fromS("eu"),
            "aws_dbe_table_name", AttributeValue.fromS("orders"),
            "aws_dbe_partition_name", AttributeValue.fromS("tenant"),
            "aws_dbe_sort_name", AttributeValue.fromS("id")),
        request.attributes());
  }

  // The keyring needs a branch key ID, so a supplier that returns none fails the call.
  @Test
  void aSupplierThatReturnsNoIdFails() {
    ItemBranchKeyIdSupplier supplier = request -> null;
    GetBranchKeyIdRequest request =
        GetBranchKeyIdRequest.builder()
            .encryptionContext(
                contextOf(
                    ItemEncryptionSchema.builder().partitionKeyName("tenant").build(),
                    Collections.singletonMap("tenant", AttributeValue.fromS("t1"))))
            .build();
    assertThrowsExactly(ValidationException.class, () -> supplier.getBranchKeyId(request));
  }

  @Test
  void contextWithoutTheKeyFails() {
    ItemBranchKeyIdSupplier supplier = request -> "unused";
    GetBranchKeyIdRequest request =
        GetBranchKeyIdRequest.builder()
            .encryptionContext(EncryptionContext.of("aws-crypto-table-name", "orders"))
            .build();
    assertEquals(
        "Invalid encryption context: Missing partition name",
        assertThrowsExactly(InvalidItemException.class, () -> supplier.getBranchKeyId(request))
            .getMessage());
  }

  // The supplier's own exception is the cause of a CustomComponentException, which names the
  // supplier.
  @Test
  void theSuppliersOwnFailureIsACustomComponentFailure() {
    IllegalStateException failure = new IllegalStateException("tenant unknown");
    ItemBranchKeyIdSupplier supplier =
        request -> {
          throw failure;
        };
    GetBranchKeyIdRequest request =
        GetBranchKeyIdRequest.builder()
            .encryptionContext(
                contextOf(
                    ItemEncryptionSchema.builder().partitionKeyName("pk").build(),
                    Collections.singletonMap("pk", AttributeValue.fromS("key"))))
            .build();
    CustomComponentException thrown =
        assertThrowsExactly(CustomComponentException.class, () -> supplier.getBranchKeyId(request));
    assertSame(failure, thrown.getCause());
    assertEquals(
        Optional.of(CustomComponentResource.of(supplier.getClass().getName())), thrown.resource());
  }

  // CustomBranchKeyIdSupplierErrorsExample: the supplier's own failed conditional write.
  @Test
  void anAwsSdkExceptionFromTheSupplierGetsTheAwsKind() {
    AwsServiceException conditionFailed =
        AwsServiceException.builder()
            .message("The conditional request failed")
            .statusCode(400)
            .awsErrorDetails(
                AwsErrorDetails.builder().errorCode("ConditionalCheckFailedException").build())
            .build();
    ItemBranchKeyIdSupplier supplier =
        request -> {
          throw conditionFailed;
        };
    GetBranchKeyIdRequest request =
        GetBranchKeyIdRequest.builder()
            .encryptionContext(
                contextOf(
                    ItemEncryptionSchema.builder().partitionKeyName("pk").build(),
                    Collections.singletonMap("pk", AttributeValue.fromS("key"))))
            .build();

    ServiceException thrown =
        assertThrowsExactly(ServiceException.class, () -> supplier.getBranchKeyId(request));

    assertSame(conditionFailed, thrown.getCause());
    assertEquals(Optional.of("ConditionalCheckFailedException"), thrown.errorCode());
    assertFalse(thrown.retryable());
  }
}
