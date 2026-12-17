// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import software.amazon.awssdk.core.ClientType;
import software.amazon.awssdk.core.SdkRequest;
import software.amazon.awssdk.core.SdkResponse;
import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttribute;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;
import software.amazon.awssdk.core.interceptor.SdkExecutionAttribute;
import software.amazon.awssdk.services.dynamodb.model.BatchExecuteStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchExecuteStatementResponse;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ExecuteStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.ExecuteStatementResponse;
import software.amazon.awssdk.services.dynamodb.model.ExecuteTransactionRequest;
import software.amazon.awssdk.services.dynamodb.model.ExecuteTransactionResponse;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemRequest;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemResponse;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;

/**
 * An SDK {@link ExecutionInterceptor} that encrypts items on their way to DynamoDB and decrypts
 * them on the way back, for the tables it is configured with. Add it to a synchronous {@code
 * DynamoDbClient} with {@code overrideConfiguration(o -> o.addExecutionInterceptor(...))}.
 *
 * <p>It rejects other services, the async client, and any operation it doesn't recognize, so a
 * DynamoDB operation added after this release can't bypass encryption.
 */
public final class DynamoDbEncryptionInterceptor implements ExecutionInterceptor {

  // The SDK's DynamoDB service name; DefaultDynamoDbBaseClientBuilder keeps its constant protected.
  private static final String DYNAMODB_SERVICE_NAME = "DynamoDb";

  private static final ExecutionAttribute<SdkRequest> ORIGINAL_REQUEST =
      new ExecutionAttribute<>("DynamoDbEncryptionOriginalRequest");

  private final DynamoDbEncryptionTransforms transforms;

  private DynamoDbEncryptionInterceptor(Builder builder) {
    this.transforms =
        DynamoDbEncryptionTransforms.builder().tableConfigs(builder.tableConfigs).build();
  }

  /** A builder; {@code tableConfigs} is required. */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * The item encryptor this interceptor uses for {@code tableName}, with exactly the settings it
   * applies to that table. Use it to encrypt or decrypt an item outside a DynamoDB call. Every call
   * for the same table returns the same encryptor.
   *
   * @param tableName the physical table name a configuration names
   * @return the item encryptor for that table
   * @throws NullPointerException if {@code tableName} is null
   * @throws ValidationException if no configuration names {@code tableName}
   */
  public DynamoDbItemEncryptor itemEncryptor(String tableName) {
    return transforms.itemEncryptor(tableName);
  }

  @Override
  public SdkRequest modifyRequest(
      Context.ModifyRequest context, ExecutionAttributes executionAttributes) {
    String operation = checkedOperation(executionAttributes);
    SdkRequest request = context.request();
    executionAttributes.putAttribute(ORIGINAL_REQUEST, request);
    // Each transform returns its input's toBuilder() copy, so the override configuration
    // (credentials, headers, timeouts) and, on responses, the metadata are carried across.
    switch (operation) {
      case "BatchExecuteStatement":
        return transforms.batchExecuteStatementInputTransform(
            (BatchExecuteStatementRequest) request);
      case "BatchGetItem":
        return transforms.batchGetItemInputTransform((BatchGetItemRequest) request);
      case "BatchWriteItem":
        return transforms.batchWriteItemInputTransform((BatchWriteItemRequest) request);
      case "DeleteItem":
        return transforms.deleteItemInputTransform((DeleteItemRequest) request);
      case "ExecuteStatement":
        return transforms.executeStatementInputTransform((ExecuteStatementRequest) request);
      case "ExecuteTransaction":
        return transforms.executeTransactionInputTransform((ExecuteTransactionRequest) request);
      case "GetItem":
        return transforms.getItemInputTransform((GetItemRequest) request);
      case "PutItem":
        return transforms.putItemInputTransform((PutItemRequest) request);
      case "Query":
        return transforms.queryInputTransform((QueryRequest) request);
      case "Scan":
        return transforms.scanInputTransform((ScanRequest) request);
      case "TransactGetItems":
        return transforms.transactGetItemsInputTransform((TransactGetItemsRequest) request);
      case "TransactWriteItems":
        return transforms.transactWriteItemsInputTransform((TransactWriteItemsRequest) request);
      case "UpdateItem":
        return transforms.updateItemInputTransform((UpdateItemRequest) request);
      default:
        // The other supported operations (table management, backups, tags) carry no items.
        return request;
    }
  }

  @Override
  public SdkResponse modifyResponse(
      Context.ModifyResponse context, ExecutionAttributes executionAttributes) {
    String operation = checkedOperation(executionAttributes);
    SdkRequest request = executionAttributes.getAttribute(ORIGINAL_REQUEST);
    SdkResponse response = context.response();
    switch (operation) {
      case "BatchExecuteStatement":
        return transforms.batchExecuteStatementOutputTransform(
            (BatchExecuteStatementRequest) request, (BatchExecuteStatementResponse) response);
      case "BatchGetItem":
        return transforms.batchGetItemOutputTransform(
            (BatchGetItemRequest) request, (BatchGetItemResponse) response);
      case "BatchWriteItem":
        return transforms.batchWriteItemOutputTransform(
            (BatchWriteItemRequest) request, (BatchWriteItemResponse) response);
      case "DeleteItem":
        return transforms.deleteItemOutputTransform(
            (DeleteItemRequest) request, (DeleteItemResponse) response);
      case "ExecuteStatement":
        return transforms.executeStatementOutputTransform(
            (ExecuteStatementRequest) request, (ExecuteStatementResponse) response);
      case "ExecuteTransaction":
        return transforms.executeTransactionOutputTransform(
            (ExecuteTransactionRequest) request, (ExecuteTransactionResponse) response);
      case "GetItem":
        return transforms.getItemOutputTransform(
            (GetItemRequest) request, (GetItemResponse) response);
      case "PutItem":
        return transforms.putItemOutputTransform(
            (PutItemRequest) request, (PutItemResponse) response);
      case "Query":
        return transforms.queryOutputTransform((QueryRequest) request, (QueryResponse) response);
      case "Scan":
        return transforms.scanOutputTransform((ScanRequest) request, (ScanResponse) response);
      case "TransactGetItems":
        return transforms.transactGetItemsOutputTransform(
            (TransactGetItemsRequest) request, (TransactGetItemsResponse) response);
      case "TransactWriteItems":
        return transforms.transactWriteItemsOutputTransform(
            (TransactWriteItemsRequest) request, (TransactWriteItemsResponse) response);
      case "UpdateItem":
        return transforms.updateItemOutputTransform(
            (UpdateItemRequest) request, (UpdateItemResponse) response);
      default:
        return response;
    }
  }

  // Both hooks check, as the Dafny-era interceptor does: the response check can't fail after the
  // request check passed, but it keeps the interceptor closed if the SDK ever calls one alone.
  private static String checkedOperation(ExecutionAttributes attributes) {
    if (!DYNAMODB_SERVICE_NAME.equals(
        attributes.getAttribute(SdkExecutionAttribute.SERVICE_NAME))) {
      throw InvalidConfigurationException.builder()
          .message(
              "DynamoDbEncryptionInterceptor does not support use with services other than DynamoDb.")
          .build();
    }
    if (attributes.getAttribute(SdkExecutionAttribute.CLIENT_TYPE) != ClientType.SYNC) {
      throw InvalidConfigurationException.builder()
          .message("DynamoDbEncryptionInterceptor does not support use with the Async client.")
          .build();
    }
    String operation = attributes.getAttribute(SdkExecutionAttribute.OPERATION_NAME);
    // The attribute may be unset.
    if (operation == null || !SUPPORTED_OPERATIONS.contains(operation)) {
      throw UnsupportedRequestException.builder()
          .message(
              "DynamoDbEncryptionInterceptor does not support use with unrecognized operation: "
                  + operation)
          .build();
    }
    return operation;
  }

  // Every operation must be recognized, so a DynamoDB operation added to the SDK later fails
  // instead of passing items through unencrypted. The list is the Dafny-era SupportedOperations.
  private static final Set<String> SUPPORTED_OPERATIONS =
      Collections.unmodifiableSet(
          new HashSet<>(
              Arrays.asList(
                  "BatchExecuteStatement",
                  "BatchGetItem",
                  "BatchWriteItem",
                  "CreateBackup",
                  "CreateGlobalTable",
                  "CreateTable",
                  "DeleteBackup",
                  "DeleteItem",
                  "DeleteTable",
                  "DescribeBackup",
                  "DescribeContinuousBackups",
                  "DescribeContributorInsights",
                  "DescribeEndpoints",
                  "DescribeExport",
                  "DescribeGlobalTable",
                  "DescribeGlobalTableSettings",
                  "DescribeImport",
                  "DescribeKinesisStreamingDestination",
                  "DescribeLimits",
                  "DescribeTable",
                  "DescribeTableReplicaAutoScaling",
                  "DescribeTimeToLive",
                  "DisableKinesisStreamingDestination",
                  "EnableKinesisStreamingDestination",
                  "ExecuteStatement",
                  "ExportTableToPointInTime",
                  "ExecuteTransaction",
                  "GetItem",
                  "ImportTable",
                  "ListBackups",
                  "ListContributorInsights",
                  "ListExports",
                  "ListGlobalTables",
                  "ListImports",
                  "ListTables",
                  "ListTagsOfResource",
                  "PutItem",
                  "Query",
                  "RestoreTableFromBackup",
                  "RestoreTableToPointInTime",
                  "Scan",
                  "TagResource",
                  "TransactGetItems",
                  "TransactWriteItems",
                  "UntagResource",
                  "UpdateContinuousBackups",
                  "UpdateContributorInsights",
                  "UpdateGlobalTable",
                  "UpdateGlobalTableSettings",
                  "UpdateItem",
                  "UpdateTable",
                  "UpdateTableReplicaAutoScaling",
                  "UpdateTimeToLive")));

  /** Builds a {@link DynamoDbEncryptionInterceptor}; set the tables with {@code tableConfigs}. */
  public static final class Builder {

    private List<DynamoDbTableEncryptionConfig> tableConfigs;

    private Builder() {}

    /**
     * The tables to encrypt; requests for any other table pass through unchanged. Required: an
     * interceptor built without it would pass every item through unencrypted. An empty list is
     * allowed, for a client whose tables are all plaintext for now.
     */
    public Builder tableConfigs(DynamoDbTableEncryptionConfig... tableConfigs) {
      return tableConfigs(Arrays.asList(tableConfigs));
    }

    /** As {@link #tableConfigs(DynamoDbTableEncryptionConfig...)}. */
    public Builder tableConfigs(Collection<DynamoDbTableEncryptionConfig> tableConfigs) {
      this.tableConfigs =
          ImmutableCopies.list(Objects.requireNonNull(tableConfigs, "tableConfigs"));
      return this;
    }

    /**
     * Builds the interceptor.
     *
     * @throws InvalidConfigurationException if {@code tableConfigs} was never set, if two
     *     configurations name the same table or logical table name, or if a table's schema or
     *     keyring and CMM choice is invalid
     */
    public DynamoDbEncryptionInterceptor build() {
      if (tableConfigs == null) {
        throw InvalidConfigurationException.builder()
            .message("Missing value for required field `tableConfigs`")
            .build();
      }
      return new DynamoDbEncryptionInterceptor(this);
    }
  }
}
