// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.errorhandling.customcomponent;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemBranchKeyIdSupplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * {@link CustomComponentException} and {@link ServiceException}: a branch key ID supplier that you
 * implemented fails.
 *
 * <ul>
 *   <li>{@link CustomComponentException}: your supplier throws an exception of its own, which
 *       arrives as the cause. {@code findCause} returns it, and {@code resource()} names the
 *       component.
 *   <li>{@link ServiceException}: a conditional DynamoDB write that your supplier makes fails.
 *       {@code errorCode()} is {@code ConditionalCheckFailedException}, and the exception is not
 *       retryable.
 * </ul>
 *
 * <p>When your component throws an AWS SDK exception or a materialproviders exception, the DB-ESDK
 * reports it with that exception's kind instead of {@link CustomComponentException}, so a throttled
 * call stays retryable.
 *
 * <p>Running this example needs AWS credentials, a key store with a branch key in it, and a
 * DynamoDB table with partition key "partition_key" (S) and sort key "sort_key" (N). It writes one
 * plaintext item to the table.
 */
public class CustomBranchKeyIdSupplierErrorsExample {

  private static final String PARTITION_KEY = "partition_key";
  private static final String SORT_KEY = "sort_key";
  private static final String ENCRYPTED_ATTRIBUTE = "attribute1";

  public static void writeWithFailingBranchKeyIdSuppliers(
    String tableName,
    String branchKeyId,
    String keyStoreTableName,
    String logicalKeyStoreName,
    String kmsKeyArn
  ) {
    try (
      DynamoDbClient keyStoreDynamoDbClient = DynamoDbClient.create();
      KmsClient keyStoreKmsClient = KmsClient.create();
      DynamoDbClient plaintextClient = DynamoDbClient.create()
    ) {
      DynamoDbKeyStore keyStore = DynamoDbKeyStore
        .builder()
        .ddbTableName(keyStoreTableName)
        .logicalKeyStoreName(logicalKeyStoreName)
        .kmsConfiguration(KmsConfiguration.kmsKeyArn(kmsKeyArn))
        .ddbClient(keyStoreDynamoDbClient)
        .kmsClient(keyStoreKmsClient)
        .build();
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName(PARTITION_KEY)
        .sortKeyName(SORT_KEY)
        .encryptAndSign(ENCRYPTED_ATTRIBUTE)
        .build();

      // Knows only tenant1, and throws for any other tenant.
      ItemBranchKeyIdSupplier tenant1OnlySupplier = request -> {
        String tenantId = request.attributes().get(PARTITION_KEY).s();
        if (!"tenant1".equals(tenantId)) {
          throw new UnknownTenantException(tenantId);
        }
        return branchKeyId;
      };
      // Claims each tenant for this application with a conditional write to a plaintext claim
      // record, under a "claim#" partition key in the same table. The write fails if another
      // application holds the claim.
      ItemBranchKeyIdSupplier claimingSupplier = request -> {
        String tenantId = request.attributes().get(PARTITION_KEY).s();
        PutItemRequest claimByThisApplication = PutItemRequest
          .builder()
          .tableName(tableName)
          .item(
            Map.of(
              PARTITION_KEY,
              AttributeValue.fromS("claim#" + tenantId),
              SORT_KEY,
              AttributeValue.fromN("0"),
              "claimed_by",
              AttributeValue.fromS("this-application")
            )
          )
          .conditionExpression(
            "attribute_not_exists(" + PARTITION_KEY + ") OR claimed_by = :me"
          )
          .expressionAttributeValues(
            Map.of(":me", AttributeValue.fromS("this-application"))
          )
          .build();
        plaintextClient.putItem(claimByThisApplication);
        return branchKeyId;
      };

      Keyring tenant1OnlyKeyring = AwsKmsHierarchicalKeyring
        .builder()
        .branchKeyIdSupplier(tenant1OnlySupplier)
        .keyStore(keyStore)
        .ttl(Duration.ofMinutes(10))
        .build();
      DynamoDbTableEncryptionConfig tenant1OnlyTableConfig =
        DynamoDbTableEncryptionConfig
          .builder()
          .tableName(tableName)
          .schema(schema)
          .keyring(tenant1OnlyKeyring)
          .build();
      DynamoDbEncryptionInterceptor tenant1OnlyInterceptor =
        DynamoDbEncryptionInterceptor
          .builder()
          .tableConfigs(tenant1OnlyTableConfig)
          .build();

      Keyring claimingKeyring = AwsKmsHierarchicalKeyring
        .builder()
        .branchKeyIdSupplier(claimingSupplier)
        .keyStore(keyStore)
        .ttl(Duration.ofMinutes(10))
        .build();
      DynamoDbTableEncryptionConfig claimingTableConfig =
        DynamoDbTableEncryptionConfig
          .builder()
          .tableName(tableName)
          .schema(schema)
          .keyring(claimingKeyring)
          .build();
      DynamoDbEncryptionInterceptor claimingInterceptor =
        DynamoDbEncryptionInterceptor
          .builder()
          .tableConfigs(claimingTableConfig)
          .build();

      PutItemRequest tenant2Write = PutItemRequest
        .builder()
        .tableName(tableName)
        .item(
          Map.of(
            PARTITION_KEY,
            AttributeValue.fromS("tenant2"),
            SORT_KEY,
            AttributeValue.fromN("0"),
            ENCRYPTED_ATTRIBUTE,
            AttributeValue.fromS("encrypt and sign me!")
          )
        )
        .build();
      PutItemRequest tenant3Write = PutItemRequest
        .builder()
        .tableName(tableName)
        .item(
          Map.of(
            PARTITION_KEY,
            AttributeValue.fromS("tenant3"),
            SORT_KEY,
            AttributeValue.fromN("0"),
            ENCRYPTED_ATTRIBUTE,
            AttributeValue.fromS("encrypt and sign me!")
          )
        )
        .build();
      // Another application already holds the claim on tenant3.
      PutItemRequest claimByAnotherApplication = PutItemRequest
        .builder()
        .tableName(tableName)
        .item(
          Map.of(
            PARTITION_KEY,
            AttributeValue.fromS("claim#tenant3"),
            SORT_KEY,
            AttributeValue.fromN("0"),
            "claimed_by",
            AttributeValue.fromS("another-application")
          )
        )
        .build();
      plaintextClient.putItem(claimByAnotherApplication);

      try (
        DynamoDbClient tenant1OnlyClient = DynamoDbClient
          .builder()
          .overrideConfiguration(overrides ->
            overrides.addExecutionInterceptor(tenant1OnlyInterceptor)
          )
          .build();
        DynamoDbClient claimingClient = DynamoDbClient
          .builder()
          .overrideConfiguration(overrides ->
            overrides.addExecutionInterceptor(claimingInterceptor)
          )
          .build()
      ) {
        putItemWhenSupplierThrows(tenant1OnlyClient, tenant2Write);
        putItemWhenSupplierConditionFails(claimingClient, tenant3Write);
      }
    }
  }

  /** Thrown by this application's branch key ID supplier for a tenant that it does not know. */
  static final class UnknownTenantException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    UnknownTenantException(String tenantId) {
      super("No branch key for tenant " + tenantId);
    }
  }

  // An exception that your branch key ID supplier throws arrives as the cause of a
  // CustomComponentException. findCause returns it when it is of the class that you pass.
  private static void putItemWhenSupplierThrows(
    DynamoDbClient dynamoDbClient,
    PutItemRequest tenant2Write
  ) {
    try {
      dynamoDbClient.putItem(tenant2Write);
    } catch (CustomComponentException exception) {
      Optional<UnknownTenantException> unknownTenant = exception.findCause(
        UnknownTenantException.class
      );
      if (unknownTenant.isPresent()) {
        System.err.println(
          "This application has no branch key for the tenant: " +
          unknownTenant.get().getMessage()
        );
        return;
      }
      throw exception;
    }
    throw new IllegalStateException(
      "Writing an item for an unknown tenant succeeded"
    );
  }

  // Your component can make conditional DynamoDB writes of its own. When one fails, the DB-ESDK
  // reports it as a ServiceException with errorCode() ConditionalCheckFailedException, which
  // is not retryable.
  // Here the supplier claims each tenant for this application with a write that fails if another
  // application holds the claim, and another application already does.
  private static void putItemWhenSupplierConditionFails(
    DynamoDbClient dynamoDbClient,
    PutItemRequest tenant3Write
  ) {
    try {
      dynamoDbClient.putItem(tenant3Write);
    } catch (ServiceException exception) {
      // The supplier's own DynamoDB call failed, so errorCode() is DynamoDB's code for it.
      if (
        exception
          .errorCode()
          .equals(Optional.of("ConditionalCheckFailedException"))
      ) {
        // Another application already claimed this tenant. Do not retry; resolve the claim first.
        System.err.println(exception.getMessage());
        return;
      }
      throw exception;
    }
    throw new IllegalStateException(
      "A write for a tenant that another application claimed succeeded"
    );
  }

  public static void main(String[] args) {
    if (args.length < 5) {
      throw new IllegalArgumentException(
        "To run this example, include the tableName, branchKeyId, keyStoreTableName, " +
        "logicalKeyStoreName and kmsKeyArn in args"
      );
    }
    writeWithFailingBranchKeyIdSuppliers(
      args[0],
      args[1],
      args[2],
      args[3],
      args[4]
    );
  }
}
