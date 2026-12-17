// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BatchExecuteStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchExecuteStatementResponse;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.BatchStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ConditionCheck;
import software.amazon.awssdk.services.dynamodb.model.Delete;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ExecuteStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.ExecuteStatementResponse;
import software.amazon.awssdk.services.dynamodb.model.ExecuteTransactionRequest;
import software.amazon.awssdk.services.dynamodb.model.ExecuteTransactionResponse;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ParameterizedStatement;
import software.amazon.awssdk.services.dynamodb.model.Put;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.awssdk.services.dynamodb.model.ReturnValue;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItem;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItem;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.Update;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemRequest;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemResponse;
import software.amazon.awssdk.services.dynamodb.model.WriteRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ExceptionBuilders;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.DataKeyBranchKeyIds;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconConfigConverter;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.QueryCount;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DecryptItemResponse;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.EncryptItemResponse;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * The DynamoDB-SDK integration layer: wraps DynamoDB request/response objects,
 * encrypting items before a write reaches DynamoDB and decrypting them after a
 * read. Mirrors the Dafny {@code DynamoDbEncryptionTransforms} middleware
 * (DynamoDbEncryptionTransforms/src/, one {@code *Transform.dfy} per operation).
 *
 * <p>A table with a {@link software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig}
 * gets its signed beacons and version tag before encryption and its encrypted beacons after, and
 * its queries and scans are rewritten to beacon form; a table without one passes through those
 * steps unchanged.
 *
 * <p>Each transform leaves a request/response for an unconfigured table
 * unchanged, so one client can front a mix of encrypted and plain tables.
 */
public final class DynamoDbEncryptionTransforms {

  private static final String BEACON_PREFIX = "aws_dbe_";

  private final Map<String, TableConfig> tableConfigs;
  private final Map<String, DynamoDbItemEncryptor> itemEncryptors;

  DynamoDbEncryptionTransforms(
    Map<String, TableConfig> tableConfigs,
    Map<String, DynamoDbItemEncryptor> itemEncryptors
  ) {
    this.tableConfigs = ImmutableCopies.map(tableConfigs);
    this.itemEncryptors = ImmutableCopies.map(itemEncryptors);
  }

  /**
   * The item encryptor these transforms use for {@code tableName}, with exactly the settings they
   * apply to it, including the signed beacons they add to the schema. Use it to encrypt or decrypt
   * an item outside a DynamoDB call. Every call for the same table returns the same encryptor.
   *
   * @param tableName the physical table name a configuration names
   * @return the item encryptor for that table
   * @throws NullPointerException if {@code tableName} is null
   * @throws ValidationException if no configuration names {@code tableName}
   */
  public DynamoDbItemEncryptor itemEncryptor(String tableName) {
    requireTableName(tableName);
    DynamoDbItemEncryptor encryptor = itemEncryptors.get(tableName);
    if (encryptor == null) {
      throw ValidationException
        .builder()
        .message("No table configuration for table " + tableName)
        .build();
    }
    return encryptor;
  }

  /**
   * The values of the table's virtual fields for {@code item}, by field name, as the beacons
   * that read them see them. A field whose source attributes are missing is left out. Empty if
   * the table is not configured or has no beacon configuration.
   *
   * <p>This computes the compound beacon values as well and fails if either can't be computed,
   * so it fails for exactly the items {@link #resolveCompoundBeacons} fails for.
   *
   * @param tableName the physical table name
   * @param item a plaintext item
   * @return an unmodifiable map from virtual field name to value
   * @throws NullPointerException if {@code tableName} or {@code item} is null
   * @throws InvalidItemException if a value can't be computed: a source attribute is a binary, a
   *     set, a list or a map, or a compound beacon part's value contains its split character
   */
  public Map<String, String> resolveVirtualFields(
    String tableName,
    Map<String, AttributeValue> item
  ) {
    return resolveAttributes(tableName, item).virtualFields();
  }

  /**
   * The plaintext values of the table's compound beacons for {@code item}, by beacon name: each
   * part's prefix and plaintext, joined on the beacon's split character, before encrypted parts
   * are hashed. A beacon no constructor can build from the item is left out. Empty if the table
   * is not configured or has no beacon configuration.
   *
   * <p>This computes the virtual field values as well and fails if either can't be computed,
   * so it fails for exactly the items {@link #resolveVirtualFields} fails for.
   *
   * @param tableName the physical table name
   * @param item a plaintext item
   * @return an unmodifiable map from compound beacon name to value
   * @throws NullPointerException if {@code tableName} or {@code item} is null
   * @throws InvalidItemException if a value can't be computed: a source attribute is a binary, a
   *     set, a list or a map, or a compound beacon part's value contains its split character
   */
  public Map<String, String> resolveCompoundBeacons(
    String tableName,
    Map<String, AttributeValue> item
  ) {
    return resolveAttributes(tableName, item).compoundBeacons();
  }

  private SearchInfo.ResolvedAttributes resolveAttributes(
    String tableName,
    Map<String, AttributeValue> item
  ) {
    requireTableName(tableName);
    Objects.requireNonNull(item, "item");
    TableConfig table = tableConfigs.get(tableName);
    if (table == null || !table.search().isPresent()) {
      return SearchInfo.ResolvedAttributes.NONE;
    }
    return table.search().get().resolveAttributes(item);
  }

  // --- PutItem ---------------------------------------------------------

  public PutItemRequest putItemInputTransform(PutItemRequest sdkInput) {
    String tableName = requireTableName(sdkInput.tableName());
    if (isPlainWrite(tableName)) {
      return sdkInput;
    }
    TableConfig table = tableConfigs.get(tableName);
    rejectLegacyWriteParameters(
      sdkInput.hasExpected(),
      sdkInput.conditionalOperator() != null
    );
    requireWriteable(sdkInput.item());
    testConditionExpression(
      table,
      sdkInput.conditionExpression(),
      sdkInput.expressionAttributeNames()
    );
    return sdkInput
      .toBuilder()
      .item(encryptForWrite(table, sdkInput.item()))
      .build();
  }

  public PutItemResponse putItemOutputTransform(
    PutItemRequest originalInput,
    PutItemResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (
      table == null ||
      !sdkOutput.hasAttributes() ||
      sdkOutput.attributes().isEmpty()
    ) {
      return sdkOutput;
    }
    Map<String, AttributeValue> plaintext = removeBeacons(
      table,
      table.itemCryptor().decryptItem(sdkOutput.attributes()).item()
    );
    return sdkOutput.toBuilder().attributes(plaintext).build();
  }

  // --- GetItem ---------------------------------------------------------

  public GetItemRequest getItemInputTransform(GetItemRequest sdkInput) {
    requireTableName(sdkInput.tableName());
    return sdkInput;
  }

  public GetItemResponse getItemOutputTransform(
    GetItemRequest originalInput,
    GetItemResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (table == null || !sdkOutput.hasItem() || sdkOutput.item().isEmpty()) {
      return sdkOutput;
    }
    Map<String, AttributeValue> plaintext = removeBeacons(
      table,
      table.itemCryptor().decryptItem(sdkOutput.item()).item()
    );
    return sdkOutput.toBuilder().item(plaintext).build();
  }

  // --- DeleteItem ------------------------------------------------------

  public DeleteItemRequest deleteItemInputTransform(
    DeleteItemRequest sdkInput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(sdkInput.tableName()));
    if (table != null) {
      rejectLegacyWriteParameters(
        sdkInput.hasExpected(),
        sdkInput.conditionalOperator() != null
      );
      testConditionExpression(
        table,
        sdkInput.conditionExpression(),
        sdkInput.expressionAttributeNames()
      );
    }
    return sdkInput;
  }

  public DeleteItemResponse deleteItemOutputTransform(
    DeleteItemRequest originalInput,
    DeleteItemResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (
      table == null ||
      !sdkOutput.hasAttributes() ||
      sdkOutput.attributes().isEmpty()
    ) {
      return sdkOutput;
    }
    Map<String, AttributeValue> plaintext = removeBeacons(
      table,
      table.itemCryptor().decryptItem(sdkOutput.attributes()).item()
    );
    return sdkOutput.toBuilder().attributes(plaintext).build();
  }

  // --- BatchGetItem ----------------------------------------------------

  public BatchGetItemRequest batchGetItemInputTransform(
    BatchGetItemRequest sdkInput
  ) {
    requireTableNameKeys(sdkInput.requestItems());
    return sdkInput;
  }

  public BatchGetItemResponse batchGetItemOutputTransform(
    BatchGetItemRequest originalInput,
    BatchGetItemResponse sdkOutput
  ) {
    requireTableNameKeys(originalInput.requestItems());
    if (!sdkOutput.hasResponses() || sdkOutput.responses().isEmpty()) {
      return sdkOutput;
    }
    Map<String, List<Map<String, AttributeValue>>> result =
      new LinkedHashMap<>();
    sdkOutput
      .responses()
      .forEach((tableName, items) -> {
        TableConfig table = tableConfigs.get(tableName);
        if (table == null) {
          result.put(tableName, items);
        } else {
          List<Map<String, AttributeValue>> decrypted = new ArrayList<>(
            items.size()
          );
          for (int i = 0; i < items.size(); i++) {
            decrypted.add(
              removeBeacons(
                table,
                decryptAt(table, items.get(i), i, "BatchGetItem", tableName).item()
              )
            );
          }
          result.put(tableName, decrypted);
        }
      });
    return sdkOutput.toBuilder().responses(result).build();
  }

  // --- TransactGetItems ------------------------------------------------

  public TransactGetItemsRequest transactGetItemsInputTransform(
    TransactGetItemsRequest sdkInput
  ) {
    for (TransactGetItem item : sdkInput.transactItems()) {
      requireTableName(item.get().tableName());
    }
    return sdkInput;
  }

  public TransactGetItemsResponse transactGetItemsOutputTransform(
    TransactGetItemsRequest originalInput,
    TransactGetItemsResponse sdkOutput
  ) {
    for (TransactGetItem item : originalInput.transactItems()) {
      requireTableName(item.get().tableName());
    }
    if (!sdkOutput.hasResponses() || sdkOutput.responses().isEmpty()) {
      return sdkOutput;
    }
    List<ItemResponse> encrypted = sdkOutput.responses();
    List<TransactGetItem> requested = originalInput.transactItems();
    if (encrypted.size() != requested.size()) {
      throw ServiceException
        .builder()
        .message(
          "Invalid TransactGetItems response for original request: Number of items returned " +
          "must equal number of items requested."
        )
        .build();
    }
    List<ItemResponse> result = new ArrayList<>(encrypted.size());
    for (int i = 0; i < encrypted.size(); i++) {
      String tableName = requested.get(i).get().tableName();
      TableConfig table = tableConfigs.get(tableName);
      ItemResponse response = encrypted.get(i);
      if (
        table == null || response.item() == null || response.item().isEmpty()
      ) {
        result.add(response);
      } else {
        Map<String, AttributeValue> plaintext = removeBeacons(
          table,
          decryptAt(table, response.item(), i, "TransactGetItems", null).item()
        );
        result.add(ItemResponse.builder().item(plaintext).build());
      }
    }
    return sdkOutput.toBuilder().responses(result).build();
  }

  // --- UpdateItem ------------------------------------------------------

  public UpdateItemRequest updateItemInputTransform(
    UpdateItemRequest sdkInput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(sdkInput.tableName()));
    if (table != null) {
      if (sdkInput.hasExpected()) {
        throw UnsupportedRequestException
          .builder()
          .message("Legacy parameter 'Expected' not supported with Encryption.")
          .build();
      }
      if (sdkInput.hasAttributeUpdates()) {
        throw UnsupportedRequestException
          .builder()
          .message("Legacy parameter 'AttributeUpdates' not supported with Encryption.")
          .build();
      }
      if (sdkInput.conditionalOperator() != null) {
        throw UnsupportedRequestException
          .builder()
          .message("Legacy parameter 'ConditionalOperator' not supported with Encryption.")
          .build();
      }
      testUpdateExpression(
        table,
        sdkInput.updateExpression(),
        sdkInput.expressionAttributeNames()
      );
    }
    return sdkInput;
  }

  public UpdateItemResponse updateItemOutputTransform(
    UpdateItemRequest originalInput,
    UpdateItemResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (
      table == null ||
      !sdkOutput.hasAttributes() ||
      sdkOutput.attributes().isEmpty()
    ) {
      return sdkOutput;
    }
    ReturnValue returnValues = originalInput.returnValues();
    boolean wholeItem =
      returnValues == ReturnValue.ALL_OLD ||
      returnValues == ReturnValue.ALL_NEW;
    if (!wholeItem) {
      // A partial item (UPDATED_OLD/UPDATED_NEW, or unset) cannot be
      // verified; a returned signed attribute is a hard error.
      for (String name : sdkOutput.attributes().keySet()) {
        if (isSigned(table, name)) {
          throw UnsupportedRequestException
            .builder()
            .message(
              "UpdateItem response contains signed attributes, but does not include the " +
              "entire item which is required for verification."
            )
            .build();
        }
      }
      return sdkOutput;
    }
    Map<String, AttributeValue> plaintext = removeBeacons(
      table,
      table.itemCryptor().decryptItem(sdkOutput.attributes()).item()
    );
    return sdkOutput.toBuilder().attributes(plaintext).build();
  }

  // --- BatchWriteItem --------------------------------------------------

  public BatchWriteItemRequest batchWriteItemInputTransform(
    BatchWriteItemRequest sdkInput
  ) {
    requireTableNameKeys(sdkInput.requestItems());
    Map<String, List<WriteRequest>> result = new LinkedHashMap<>();
    sdkInput
      .requestItems()
      .forEach((tableName, writeRequests) -> {
        if (isPlainWrite(tableName)) {
          result.put(tableName, writeRequests);
          return;
        }
        TableConfig table = tableConfigs.get(tableName);
        List<WriteRequest> encrypted = new ArrayList<>(writeRequests.size());
        for (WriteRequest request : writeRequests) {
          if (request.putRequest() == null) {
            encrypted.add(request);
          } else {
            requireWriteable(request.putRequest().item());
            Map<String, AttributeValue> item = encryptForWrite(
              table,
              request.putRequest().item()
            );
            encrypted.add(
              request
                .toBuilder()
                .putRequest(PutRequest.builder().item(item).build())
                .build()
            );
          }
        }
        result.put(tableName, encrypted);
      });
    return sdkInput.toBuilder().requestItems(result).build();
  }

  public BatchWriteItemResponse batchWriteItemOutputTransform(
    BatchWriteItemRequest originalInput,
    BatchWriteItemResponse sdkOutput
  ) {
    requireTableNameKeys(originalInput.requestItems());
    if (
      !sdkOutput.hasUnprocessedItems() || sdkOutput.unprocessedItems().isEmpty()
    ) {
      return sdkOutput;
    }
    Map<String, List<WriteRequest>> result = new LinkedHashMap<>();
    sdkOutput
      .unprocessedItems()
      .forEach((tableName, writeRequests) -> {
        if (isPlainWrite(tableName)) {
          result.put(tableName, writeRequests);
          return;
        }
        List<WriteRequest> sourceRequests = originalInput
          .requestItems()
          .get(tableName);
        if (sourceRequests == null) {
          throw ServiceException
            .builder()
            .message(
              tableName +
              " in UnprocessedItems for BatchWriteItem response, but not in original request."
            )
            .build();
        }
        TableConfig table = tableConfigs.get(tableName);
        List<WriteRequest> restored = new ArrayList<>(writeRequests.size());
        for (WriteRequest request : writeRequests) {
          if (request.putRequest() == null) {
            restored.add(request);
          } else {
            restored.add(
              originalWriteRequest(
                table,
                sourceRequests,
                request.putRequest().item()
              )
            );
          }
        }
        result.put(tableName, restored);
      });
    return sdkOutput.toBuilder().unprocessedItems(result).build();
  }

  // --- TransactWriteItems ----------------------------------------------

  public TransactWriteItemsRequest transactWriteItemsInputTransform(
    TransactWriteItemsRequest sdkInput
  ) {
    // The Dafny-compiled transforms convert the whole request before any check, so a missing table
    // name fails first. Then Dafny checks that every item names an action before it looks at any
    // item's expressions.
    for (TransactWriteItem item : sdkInput.transactItems()) {
      requireActionTableNames(item);
    }
    for (TransactWriteItem item : sdkInput.transactItems()) {
      if (
        item.put() == null &&
        item.update() == null &&
        item.delete() == null &&
        item.conditionCheck() == null
      ) {
        throw UnsupportedRequestException
          .builder()
          .message("Each item in TransactWriteItems must specify at least one supported operation.")
          .build();
      }
    }
    List<TransactWriteItem> result = new ArrayList<>(
      sdkInput.transactItems().size()
    );
    for (TransactWriteItem item : sdkInput.transactItems()) {
      ConditionCheck conditionCheck = item.conditionCheck();
      if (
        conditionCheck != null &&
        tableConfigs.containsKey(conditionCheck.tableName())
      ) {
        testConditionExpression(
          tableConfigs.get(conditionCheck.tableName()),
          conditionCheck.conditionExpression(),
          conditionCheck.expressionAttributeNames()
        );
      }
      Delete delete = item.delete();
      if (delete != null && tableConfigs.containsKey(delete.tableName())) {
        testConditionExpression(
          tableConfigs.get(delete.tableName()),
          delete.conditionExpression(),
          delete.expressionAttributeNames()
        );
      }
      Update update = item.update();
      if (update != null && tableConfigs.containsKey(update.tableName())) {
        TableConfig table = tableConfigs.get(update.tableName());
        testUpdateExpression(
          table,
          update.updateExpression(),
          update.expressionAttributeNames()
        );
        testConditionExpression(
          table,
          update.conditionExpression(),
          update.expressionAttributeNames()
        );
      }
      Put put = item.put();
      if (put != null && !isPlainWrite(put.tableName())) {
        TableConfig table = tableConfigs.get(put.tableName());
        requireWriteable(put.item());
        testConditionExpression(
          table,
          put.conditionExpression(),
          put.expressionAttributeNames()
        );
        Map<String, AttributeValue> encrypted = encryptForWrite(
          table,
          put.item()
        );
        result.add(
          item.toBuilder().put(put.toBuilder().item(encrypted).build()).build()
        );
      } else {
        result.add(item);
      }
    }
    return sdkInput.toBuilder().transactItems(result).build();
  }

  public TransactWriteItemsResponse transactWriteItemsOutputTransform(
    TransactWriteItemsRequest originalInput,
    TransactWriteItemsResponse sdkOutput
  ) {
    for (TransactWriteItem item : originalInput.transactItems()) {
      requireActionTableNames(item);
    }
    return sdkOutput;
  }

  // --- Query / Scan ----------------------------------------------------

  public QueryRequest queryInputTransform(QueryRequest sdkInput) {
    String tableName = requireTableName(sdkInput.tableName());
    if (!tableConfigs.containsKey(tableName)) {
      return sdkInput;
    }
    rejectLegacyReadParameters(
      sdkInput.hasAttributesToGet(),
      sdkInput.hasKeyConditions(),
      sdkInput.hasQueryFilter(),
      sdkInput.conditionalOperator() != null
    );
    requireExpressionLengths(sdkInput.keyConditionExpression(), sdkInput.filterExpression());
    TableConfig table = tableConfigs.get(tableName);
    Optional<SearchInfo> search = table.search();
    if (!search.isPresent()) {
      refuseEncryptedAttribute(table, sdkInput.keyConditionExpression(), sdkInput.expressionAttributeNames());
      refuseEncryptedAttribute(table, sdkInput.filterExpression(), sdkInput.expressionAttributeNames());
      return sdkInput;
    }
    ExpressionContext context = new ExpressionContext(
      sdkInput.keyConditionExpression(),
      sdkInput.filterExpression(),
      sdkInput.hasExpressionAttributeValues()
        ? sdkInput.expressionAttributeValues()
        : null,
      sdkInput.hasExpressionAttributeNames()
        ? sdkInput.expressionAttributeNames()
        : null
    );
    ExpressionContext rewritten = search.get().beaconizeQuery(context);
    return sdkInput
      .toBuilder()
      .keyConditionExpression(rewritten.keyExpression())
      .filterExpression(rewritten.filterExpression())
      .expressionAttributeNames(rewritten.names())
      .expressionAttributeValues(rewritten.values())
      .build();
  }

  /**
   * How many queries {@code query} needs to read every partition of the beacons its key condition
   * compares values against (Dafny {@code GetNumberOfQueries}). On a table whose maximum number
   * of partitions is above 1, send the query once for each partition number from 0 to this count
   * - 1, naming the number in {@code :aws_dbe_partition}; with a maximum of 1, send it once and
   * don't name a partition. {@link DynamoDbTableEncryptionConfig#partitionQueries} builds those
   * queries. Makes no DynamoDB call.
   *
   * @param query a query on any table
   * @return 1 to the table's maximum number of partitions; 1 when the table is not configured or
   *     has no beacons
   * @throws NullPointerException if {@code query} is null or names no table
   * @throws UnsupportedRequestException if the key condition is over 4096 characters or uses a
   *     value the query's values don't hold
   */
  public int numberOfQueries(QueryRequest query) {
    Objects.requireNonNull(query, "query");
    TableConfig table = tableConfigs.get(requireTableName(query.tableName()));
    if (table == null || !table.search().isPresent()) {
      return 1;
    }
    return table
      .search()
      .get()
      .numberOfQueries(
        query.keyConditionExpression(),
        query.hasExpressionAttributeValues() ? query.expressionAttributeValues() : null
      );
  }

  public QueryResponse queryOutputTransform(
    QueryRequest originalInput,
    QueryResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (table == null || !sdkOutput.hasItems() || sdkOutput.items().isEmpty()) {
      return sdkOutput;
    }
    Optional<SearchInfo> search = table.search();
    if (!search.isPresent()) {
      List<Map<String, AttributeValue>> items = decryptItems(table, sdkOutput.items(), "Query");
      requireExpressionLengths(
        originalInput.keyConditionExpression(),
        originalInput.filterExpression()
      );
      return sdkOutput.toBuilder().items(items).build();
    }
    ExpressionContext context = new ExpressionContext(
      originalInput.keyConditionExpression(),
      originalInput.filterExpression(),
      originalInput.hasExpressionAttributeValues()
        ? originalInput.expressionAttributeValues()
        : null,
      originalInput.hasExpressionAttributeNames()
        ? originalInput.expressionAttributeNames()
        : null
    );
    List<Map<String, AttributeValue>> items = filterAndStrip(
      table,
      search.get(),
      sdkOutput.items(),
      context,
      "Query"
    );
    QueryResponse.Builder builder = sdkOutput.toBuilder().items(items);
    if (sdkOutput.count() != null) {
      builder.count(items.size());
    }
    return builder.build();
  }

  public ScanRequest scanInputTransform(ScanRequest sdkInput) {
    String tableName = requireTableName(sdkInput.tableName());
    if (!tableConfigs.containsKey(tableName)) {
      return sdkInput;
    }
    rejectLegacyReadParameters(
      sdkInput.hasAttributesToGet(),
      sdkInput.hasScanFilter(),
      false,
      sdkInput.conditionalOperator() != null
    );
    requireExpressionLengths(null, sdkInput.filterExpression());
    TableConfig table = tableConfigs.get(tableName);
    Optional<SearchInfo> search = table.search();
    if (!search.isPresent()) {
      refuseEncryptedAttribute(table, sdkInput.filterExpression(), sdkInput.expressionAttributeNames());
      return sdkInput;
    }
    ExpressionContext context = new ExpressionContext(
      null,
      sdkInput.filterExpression(),
      sdkInput.hasExpressionAttributeValues()
        ? sdkInput.expressionAttributeValues()
        : null,
      sdkInput.hasExpressionAttributeNames()
        ? sdkInput.expressionAttributeNames()
        : null
    );
    ExpressionContext rewritten = search.get().beaconizeScan(context);
    return sdkInput
      .toBuilder()
      .filterExpression(rewritten.filterExpression())
      .expressionAttributeNames(rewritten.names())
      .expressionAttributeValues(rewritten.values())
      .build();
  }

  public ScanResponse scanOutputTransform(
    ScanRequest originalInput,
    ScanResponse sdkOutput
  ) {
    TableConfig table = tableConfigs.get(requireTableName(originalInput.tableName()));
    if (table == null || !sdkOutput.hasItems() || sdkOutput.items().isEmpty()) {
      return sdkOutput;
    }
    Optional<SearchInfo> search = table.search();
    if (!search.isPresent()) {
      List<Map<String, AttributeValue>> items = decryptItems(table, sdkOutput.items(), "Scan");
      requireExpressionLengths(null, originalInput.filterExpression());
      return sdkOutput.toBuilder().items(items).build();
    }
    ExpressionContext context = new ExpressionContext(
      null,
      originalInput.filterExpression(),
      originalInput.hasExpressionAttributeValues()
        ? originalInput.expressionAttributeValues()
        : null,
      originalInput.hasExpressionAttributeNames()
        ? originalInput.expressionAttributeNames()
        : null
    );
    List<Map<String, AttributeValue>> items = filterAndStrip(
      table,
      search.get(),
      sdkOutput.items(),
      context,
      "Scan"
    );
    ScanResponse.Builder builder = sdkOutput.toBuilder().items(items);
    if (sdkOutput.count() != null) {
      builder.count(items.size());
    }
    return builder.build();
  }

  // --- PartiQL (unsupported on encrypted tables) -----------------------

  public ExecuteStatementRequest executeStatementInputTransform(
    ExecuteStatementRequest sdkInput
  ) {
    rejectEncryptedTableStatement(sdkInput.statement());
    return sdkInput;
  }

  public ExecuteStatementResponse executeStatementOutputTransform(
    ExecuteStatementRequest originalInput,
    ExecuteStatementResponse sdkOutput
  ) {
    return sdkOutput;
  }

  public BatchExecuteStatementRequest batchExecuteStatementInputTransform(
    BatchExecuteStatementRequest sdkInput
  ) {
    for (BatchStatementRequest request : sdkInput.statements()) {
      rejectEncryptedTableStatement(request.statement());
    }
    return sdkInput;
  }

  public BatchExecuteStatementResponse batchExecuteStatementOutputTransform(
    BatchExecuteStatementRequest originalInput,
    BatchExecuteStatementResponse sdkOutput
  ) {
    return sdkOutput;
  }

  public ExecuteTransactionRequest executeTransactionInputTransform(
    ExecuteTransactionRequest sdkInput
  ) {
    for (ParameterizedStatement statement : sdkInput.transactStatements()) {
      rejectEncryptedTableStatement(statement.statement());
    }
    return sdkInput;
  }

  public ExecuteTransactionResponse executeTransactionOutputTransform(
    ExecuteTransactionRequest originalInput,
    ExecuteTransactionResponse sdkOutput
  ) {
    return sdkOutput;
  }

  // PartiQL is unsupported on encrypted tables. An unparseable table name is a
  // hard failure (never passed through), matching the Dafny :- propagation.
  private void rejectEncryptedTableStatement(String statement) {
    String tableName = PartiqlStatement.tableFromStatement(statement);
    if (tableName == null) {
      throw UnsupportedRequestException
        .builder()
        .message("Unable to extract table name from PartiQL statement.")
        .build();
    }
    if (tableConfigs.containsKey(tableName)) {
      throw UnsupportedRequestException
        .builder()
        .message("PartiQL statements are not supported on encrypted tables.")
        .build();
    }
  }

  // --- shared helpers --------------------------------------------------

  // Dafny can't express a request with no table name: TableName is a required member. The
  // Dafny-compiled transforms convert the whole request to Dafny first, and that conversion throws
  // NullPointerException for a missing table name. This fails the same way before any table
  // lookup, so a missing name never reads as a table with no configuration.
  private static String requireTableName(String tableName) {
    return Objects.requireNonNull(tableName, "tableName must not be null.");
  }

  // The batch operations key their requests by table name, and the SDK's copy of the map keeps a
  // null key.
  private static void requireTableNameKeys(Map<String, ?> requestsByTable) {
    for (String tableName : requestsByTable.keySet()) {
      requireTableName(tableName);
    }
  }

  private static void requireActionTableNames(TransactWriteItem item) {
    if (item.conditionCheck() != null) {
      requireTableName(item.conditionCheck().tableName());
    }
    if (item.delete() != null) {
      requireTableName(item.delete().tableName());
    }
    if (item.update() != null) {
      requireTableName(item.update().tableName());
    }
    if (item.put() != null) {
      requireTableName(item.put().tableName());
    }
  }

  private boolean isPlainWrite(String tableName) {
    TableConfig table = tableConfigs.get(tableName);
    return (
      table == null ||
      table.plaintextOverride() ==
        PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ
    );
  }

  private static void rejectLegacyWriteParameters(
    boolean hasExpected,
    boolean hasConditionalOperator
  ) {
    if (hasExpected) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy parameter 'Expected' not supported with Encryption.")
        .build();
    }
    if (hasConditionalOperator) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy parameter 'ConditionalOperator' not supported with Encryption.")
        .build();
    }
  }

  // Fails if the condition expression references an encrypted attribute, per
  // Dafny TestConditionExpression. A null expression trivially passes.
  private void testConditionExpression(
    TableConfig table,
    String expression,
    Map<String, String> names
  ) {
    if (expression == null) {
      return;
    }
    List<String> encrypted = new ArrayList<>();
    for (String attribute : ConditionExpressionParser.extractAttributes(
      expression,
      names
    )) {
      if (isEncrypted(table, attribute)) {
        encrypted.add(attribute);
      }
    }
    if (!encrypted.isEmpty()) {
      throw UnsupportedRequestException
        .builder()
        .message(
          "Condition Expressions forbidden on encrypted attributes : " +
          String.join(",", encrypted)
        )
        .build();
    }
  }

  // Dafny TestBeaconize, for a table with no beacons: DynamoDB holds only the ciphertext of an
  // ENCRYPT_AND_SIGN attribute, so an expression that reads one can't match. An attribute token is
  // looked up in names when it is a key there; a document path is one token and is not an
  // attribute name. A null expression passes. Dafny's message is "Query is using encrypted field :
  // <name>."; this one says what is missing, and reads right for a Scan too.
  private static void refuseEncryptedAttribute(TableConfig table, String expression, Map<String, String> names) {
    if (expression == null) {
      return;
    }
    for (ExpressionTokenizer.Token token : ExpressionTokenizer.parse(expression)) {
      if (token instanceof ExpressionTokenizer.Token.Attribute) {
        ExpressionTokenizer.Token.Attribute attribute = (ExpressionTokenizer.Token.Attribute) token;
        String name = names.getOrDefault(attribute.text(), attribute.text());
        if (isEncrypted(table, name)) {
          throw UnsupportedRequestException
            .builder()
            .message("Field " + name + " is encrypted, and cannot be searched without a beacon.")
            .build();
        }
      }
    }
  }

  // Fails if the update expression references a signed attribute, per Dafny
  // TestUpdateExpression. A null expression trivially passes.
  private void testUpdateExpression(
    TableConfig table,
    String expression,
    Map<String, String> names
  ) {
    if (expression == null) {
      return;
    }
    List<String> signed = new ArrayList<>();
    for (String attribute : UpdateExpressionParser.extractAttributes(expression, names)) {
      if (isSigned(table, attribute)) {
        signed.add(attribute);
      }
    }
    if (!signed.isEmpty()) {
      throw UnsupportedRequestException
        .builder()
        .message(
          "Update Expressions forbidden on signed attributes : " +
          String.join(",", signed)
        )
        .build();
    }
  }

  private static boolean isEncrypted(TableConfig table, String attribute) {
    return (
      table.attributeActionsOnEncrypt().get(attribute) ==
      CryptoAction.ENCRYPT_AND_SIGN
    );
  }

  private static boolean isSigned(TableConfig table, String attribute) {
    CryptoAction action = table.attributeActionsOnEncrypt().get(attribute);
    return action != null && action != CryptoAction.DO_NOTHING;
  }

  // Rejects an item unsuitable for writing: no attribute name may begin with
  // the reserved "aws_dbe_" prefix.
  private static void requireWriteable(Map<String, AttributeValue> item) {
    for (String name : item.keySet()) {
      if (name.startsWith(BEACON_PREFIX)) {
        throw InvalidItemException
          .builder()
          .message(
            "Attribute name " +
            name +
            " not allowed; names starting with \"aws_dbe_\" are reserved."
          )
          .build();
      }
    }
  }

  // Encrypt a plaintext item for a write, after requireWriteable. With beacons: choose the
  // item's partition, add the signed beacons, encrypt, then append the encrypted beacons, both
  // computed for that partition.
  private Map<String, AttributeValue> encryptForWrite(
    TableConfig table,
    Map<String, AttributeValue> item
  ) {
    if (!table.search().isPresent()) {
      return table.itemCryptor().encryptItem(item).item();
    }
    SearchInfo search = table.search().get();
    int partition = search.writePartition(item);
    ItemCryptor.Result encrypted = table
      .itemCryptor()
      .encryptItem(search.addSignedBeacons(item, partition));
    return merge(encrypted.item(), search.encryptedBeacons(item, partition, encrypted.parsedHeader()));
  }

  private List<Map<String, AttributeValue>> decryptItems(
    TableConfig table,
    List<Map<String, AttributeValue>> items,
    String operation
  ) {
    List<Map<String, AttributeValue>> decrypted = new ArrayList<>(items.size());
    for (int i = 0; i < items.size(); i++) {
      decrypted.add(removeBeacons(table, decryptAt(table, items.get(i), i, operation, null).item()));
    }
    return decrypted;
  }

  // A read of several items names a failing item by its index in the response, never by its key
  // values, which can be secret; the exception keeps the item's kind and details. The message is
  // built only when an item fails.
  private static ItemCryptor.Result decryptAt(
    TableConfig table,
    Map<String, AttributeValue> item,
    int index,
    String operation,
    String tableName
  ) {
    try {
      return table.itemCryptor().decryptItem(item);
    } catch (DynamoDbEncryptionException e) {
      String inTable = tableName == null ? "" : "for table " + tableName + " ";
      throw ExceptionBuilders.located(
        e,
        "Failed to decrypt item at index " + index + " " + inTable + "of the " + operation +
        " response: "
      );
    }
  }

  // The search-path Query/Scan output (DDBSupport QueryOutputForBeacons): decrypt each item
  // keeping its beacons, re-filter the decrypted superset against the original expressions,
  // then strip beacons from the survivors. The caller updates the response Count. On a
  // multi-tenant table, an item of another tenant than the one the request names is left out
  // (QueryTransform.dfy and ScanTransform.dfy Output).
  private List<Map<String, AttributeValue>> filterAndStrip(
    TableConfig table,
    SearchInfo search,
    List<Map<String, AttributeValue>> encrypted,
    ExpressionContext originalContext,
    String operation
  ) {
    Optional<byte[]> tenant = search.resultBeaconKeyId(originalContext).map(id -> id.getBytes(StandardCharsets.UTF_8));
    List<Map<String, AttributeValue>> decrypted = new ArrayList<>(
      encrypted.size()
    );
    for (int i = 0; i < encrypted.size(); i++) {
      ItemCryptor.Result result = decryptAt(table, encrypted.get(i), i, operation, null);
      if (!tenant.isPresent() || !result.parsedHeader().isPresent() || belongsToTenant(result.parsedHeader().get(), tenant.get(), i, operation)) {
        decrypted.add(result.item());
      }
    }
    requireExpressionLengths(originalContext.keyExpression(), originalContext.filterExpression());
    List<Map<String, AttributeValue>> filtered = search.filterResults(
      originalContext,
      decrypted
    );
    List<Map<String, AttributeValue>> trimmed = new ArrayList<>(
      filtered.size()
    );
    for (Map<String, AttributeValue> item : filtered) {
      trimmed.add(removeBeacons(table, item));
    }
    return trimmed;
  }

  // Whether a decrypted item's one data key is wrapped with the tenant's branch key: its key
  // provider info is the branch key ID.
  private static boolean belongsToTenant(ParsedHeader header, byte[] tenant, int index, String operation) {
    Optional<byte[]> keyProviderInfo = DataKeyBranchKeyIds.onlyKeyProviderInfo(header);
    if (!keyProviderInfo.isPresent()) {
      throw InvalidItemException
        .builder()
        .message(operation + " result item at index " + index + " has more than one Encrypted Data Key")
        .build();
    }
    return Arrays.equals(keyProviderInfo.get(), tenant);
  }

  // Dafny DDBSupport.ValidateExpressionLength: Query and Scan refuse a key condition or filter
  // expression over 4096 characters (UTF-16 code units, after DynamoDB's 4 KB expression limit)
  // before the expression parser sees it, and check again on the output, after decrypting,
  // against the original request.
  private static void requireExpressionLengths(String keyCondition, String filter) {
    QueryCount.requireExpressionLength(keyCondition, "KeyConditionExpression");
    QueryCount.requireExpressionLength(filter, "FilterExpression");
  }

  private static void rejectLegacyReadParameters(
    boolean hasAttributesToGet,
    boolean hasConditions,
    boolean hasFilter,
    boolean hasConditionalOperator
  ) {
    if (hasAttributesToGet) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy parameter 'AttributesToGet' not supported with Encryption.")
        .build();
    }
    if (hasConditions) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy KeyConditions/ScanFilter parameter not supported with Encryption.")
        .build();
    }
    if (hasFilter) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy parameter 'QueryFilter' not supported with Encryption.")
        .build();
    }
    if (hasConditionalOperator) {
      throw UnsupportedRequestException
        .builder()
        .message("Legacy parameter 'ConditionalOperator' not supported with Encryption.")
        .build();
    }
  }

  // Finds the original (plaintext) request matching an unprocessed put by
  // partition (and sort) key, so an unprocessed put is restored to plaintext.
  private static WriteRequest originalWriteRequest(
    TableConfig table,
    List<WriteRequest> sourceRequests,
    Map<String, AttributeValue> unprocessedItem
  ) {
    String partitionKey = table.partitionKeyName();
    AttributeValue partitionValue = unprocessedItem.get(partitionKey);
    if (partitionValue == null) {
      throw ServiceException
        .builder()
        .message("Required partition key not in unprocessed item.")
        .build();
    }
    Optional<String> sortKey = table.sortKeyName();
    for (WriteRequest candidate : sourceRequests) {
      if (candidate.putRequest() == null) {
        continue;
      }
      Map<String, AttributeValue> item = candidate.putRequest().item();
      boolean partitionMatches = partitionValue.equals(item.get(partitionKey));
      boolean sortMatches =
        !sortKey.isPresent() ||
        (unprocessedItem.get(sortKey.get()) != null &&
          unprocessedItem.get(sortKey.get()).equals(item.get(sortKey.get())));
      if (partitionMatches && sortMatches) {
        return candidate;
      }
    }
    throw ServiceException
      .builder()
      .message("Item in UnprocessedItems not found in original request.")
      .build();
  }

  // Strips every attribute whose name begins with the reserved "aws_dbe_"
  // prefix, leaving the rest unchanged (Dafny RemoveBeacons/DoRemoveBeacons).
  // Search-independent: a decrypted item still carries any stored beacon
  // attributes, which the caller must not see.
  private static Map<String, AttributeValue> removeBeacons(
    TableConfig table,
    Map<String, AttributeValue> item
  ) {
    Map<String, AttributeValue> out = new LinkedHashMap<>();
    for (Map.Entry<String, AttributeValue> entry : item.entrySet()) {
      if (!entry.getKey().startsWith(BEACON_PREFIX)) {
        out.put(entry.getKey(), entry.getValue());
      }
    }
    return out;
  }

  private static Map<String, AttributeValue> merge(
    Map<String, AttributeValue> base,
    Map<String, AttributeValue> additions
  ) {
    if (additions.isEmpty()) {
      return base;
    }
    Map<String, AttributeValue> merged = new LinkedHashMap<>(base);
    merged.putAll(additions);
    return merged;
  }

  /** A builder; {@code tableConfigs} is required. */
  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link DynamoDbEncryptionTransforms} for a set of encrypted tables. */
  public static final class Builder {

    private List<DynamoDbTableEncryptionConfig> tableConfigs;

    private Builder() {}

    /** The tables to encrypt; requests for any other table pass through unchanged. */
    public Builder tableConfigs(DynamoDbTableEncryptionConfig... tableConfigs) {
      return tableConfigs(Arrays.asList(tableConfigs));
    }

    /** As {@link #tableConfigs(DynamoDbTableEncryptionConfig...)}. */
    public Builder tableConfigs(Collection<DynamoDbTableEncryptionConfig> tableConfigs) {
      this.tableConfigs = ImmutableCopies.list(Objects.requireNonNull(tableConfigs, "tableConfigs"));
      return this;
    }

    /**
     * @throws InvalidConfigurationException if {@code tableConfigs} was never set, if two
     *     configurations name the same table or the same
     *     logical table name, if a table's beacon configuration doesn't fit its schema, or if a
     *     table's schema or keyring and CMM choice is invalid
     */
    public DynamoDbEncryptionTransforms build() {
      if (tableConfigs == null) {
        throw InvalidConfigurationException
          .builder()
          .message("Missing value for required field `tableConfigs`")
          .build();
      }
      // Dafny visits the tables in an unspecified order (SortedSets.SetToSequence is the set's
      // iteration order), so with several bad tables any one may be reported; this uses the
      // caller's order.
      Map<String, TableConfig> tables = new LinkedHashMap<>();
      Map<String, DynamoDbItemEncryptor> itemEncryptors = new HashMap<>();
      Set<String> logicalTableNames = new HashSet<>();
      for (DynamoDbTableEncryptionConfig config : tableConfigs) {
        if (tables.containsKey(config.tableName())) {
          throw InvalidConfigurationException
            .builder()
            .message("Duplicate configuration for table " + config.tableName())
            .build();
        }
        // Dafny checks the logical name before it builds that table's item encryptor.
        if (!logicalTableNames.add(config.logicalTableName())) {
          throw InvalidConfigurationException
            .builder()
            .message(
              "Duplicate logical table mapped to multiple physical tables: " +
              config.logicalTableName()
            )
            .build();
        }
        Optional<BeaconConfigConverter.SearchBeacons> search = BeaconConfigConverter.convert(config);
        ItemEncryptionSchema schema = BeaconConfigConverter.itemEncryptionSchema(config);
        DynamoDbItemEncryptor itemEncryptor = itemEncryptor(config, schema);
        itemEncryptors.put(config.tableName(), itemEncryptor);
        tables.put(config.tableName(), tableConfig(config, schema, itemEncryptor, search));
      }
      return new DynamoDbEncryptionTransforms(tables, itemEncryptors);
    }

    private static DynamoDbItemEncryptor itemEncryptor(
      DynamoDbTableEncryptionConfig config,
      ItemEncryptionSchema schema
    ) {
      DynamoDbItemEncryptor.Builder encryptor = DynamoDbItemEncryptor
        .builder()
        .logicalTableName(config.logicalTableName())
        .schema(schema)
        .plaintextOverride(config.plaintextOverride());
      config.keyring().ifPresent(encryptor::keyring);
      config.cmm().ifPresent(encryptor::cmm);
      config.algorithmSuite().ifPresent(encryptor::algorithmSuite);
      return encryptor.build();
    }

    private static WritePartitions writePartitions(DynamoDbTableEncryptionConfig config) {
      BeaconConfig beacons = config.beaconConfig().get();
      return new WritePartitions(
        beacons.maximumNumberOfPartitions(),
        beacons.partitionSelector().orElse(null),
        config.logicalTableName(),
        config.tableName()
      );
    }

    private static TableConfig tableConfig(
      DynamoDbTableEncryptionConfig config,
      ItemEncryptionSchema schema,
      DynamoDbItemEncryptor itemEncryptor,
      Optional<BeaconConfigConverter.SearchBeacons> search
    ) {
      TableConfig.Builder table = TableConfig
        .builder()
        .logicalTableName(config.logicalTableName())
        .partitionKeyName(schema.partitionKeyName())
        .attributeActionsOnEncrypt(schema.attributeActionsOnEncrypt())
        .plaintextOverride(config.plaintextOverride())
        .itemCryptor(new ItemCryptor() {
          @Override
          public Result encryptItem(Map<String, AttributeValue> item) {
            EncryptItemResponse encrypted = itemEncryptor.encryptItem(item);
            return new Result(encrypted.encryptedItem(), encrypted.parsedHeader());
          }

          @Override
          public Result decryptItem(Map<String, AttributeValue> item) {
            DecryptItemResponse decrypted = itemEncryptor.decryptItem(item);
            return new Result(decrypted.plaintextItem(), decrypted.parsedHeader());
          }
        });
      schema.sortKeyName().ifPresent(table::sortKeyName);
      search.ifPresent(beacons ->
        table.search(
          new SearchInfo(
            beacons.beaconVersion(),
            beacons.keyProvider(),
            beacons.beaconKeyField(),
            writePartitions(config)
          )
        )
      );
      return table.build();
    }
  }
}
