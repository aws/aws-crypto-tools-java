// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server;

import aws.cryptography.dbesdk.testserver.server.model.BatchExecuteStatementInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchExecuteStatementInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.BatchExecuteStatementOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchExecuteStatementOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.BatchGetItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchGetItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.BatchGetItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchGetItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.BatchWriteItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchWriteItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.BatchWriteItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.BatchWriteItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.CreateClientInput;
import aws.cryptography.dbesdk.testserver.server.model.CreateClientOutput;
import aws.cryptography.dbesdk.testserver.server.model.CreateStructuredClientInput;
import aws.cryptography.dbesdk.testserver.server.model.CreateStructuredClientOutput;
import aws.cryptography.dbesdk.testserver.server.model.CreateTransformsClientInput;
import aws.cryptography.dbesdk.testserver.server.model.CreateTransformsClientOutput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptItemInput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptItemOutput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptPathStructureInput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptPathStructureOutput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptStructureInput;
import aws.cryptography.dbesdk.testserver.server.model.DecryptStructureOutput;
import aws.cryptography.dbesdk.testserver.server.model.DeleteItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.DeleteItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.DeleteItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.DeleteItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptItemInput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptItemOutput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptPathStructureInput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptPathStructureOutput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptStructureInput;
import aws.cryptography.dbesdk.testserver.server.model.EncryptStructureOutput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteStatementInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteStatementInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteStatementOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteStatementOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteTransactionInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteTransactionInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteTransactionOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ExecuteTransactionOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.GenericServerError;
import aws.cryptography.dbesdk.testserver.server.model.GetEncryptedDataKeyDescriptionInput;
import aws.cryptography.dbesdk.testserver.server.model.GetEncryptedDataKeyDescriptionOutput;
import aws.cryptography.dbesdk.testserver.server.model.GetItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.GetItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.GetItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.GetItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.GetNumberOfQueriesInput;
import aws.cryptography.dbesdk.testserver.server.model.GetNumberOfQueriesOutput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.QueryInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.QueryInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.QueryOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.QueryOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.ResolveAuthActionsInput;
import aws.cryptography.dbesdk.testserver.server.model.ResolveAuthActionsOutput;
import aws.cryptography.dbesdk.testserver.server.model.ScanInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ScanInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.ScanOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.ScanOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.TransactGetItemsInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactGetItemsInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.TransactGetItemsOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactGetItemsOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.UpdateItemInputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.UpdateItemInputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.model.UpdateItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.UpdateItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.service.BatchExecuteStatementInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.BatchExecuteStatementOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.BatchGetItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.BatchGetItemOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.BatchWriteItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.BatchWriteItemOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.CreateClientOperation;
import aws.cryptography.dbesdk.testserver.server.service.CreateStructuredClientOperation;
import aws.cryptography.dbesdk.testserver.server.service.CreateTransformsClientOperation;
import aws.cryptography.dbesdk.testserver.server.service.DecryptItemOperation;
import aws.cryptography.dbesdk.testserver.server.service.DecryptPathStructureOperation;
import aws.cryptography.dbesdk.testserver.server.service.DecryptStructureOperation;
import aws.cryptography.dbesdk.testserver.server.service.DeleteItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.DeleteItemOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.EncryptItemOperation;
import aws.cryptography.dbesdk.testserver.server.service.EncryptPathStructureOperation;
import aws.cryptography.dbesdk.testserver.server.service.EncryptStructureOperation;
import aws.cryptography.dbesdk.testserver.server.service.ExecuteStatementInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.ExecuteStatementOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.ExecuteTransactionInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.ExecuteTransactionOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.GetEncryptedDataKeyDescriptionOperation;
import aws.cryptography.dbesdk.testserver.server.service.GetItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.GetItemOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.GetNumberOfQueriesOperation;
import aws.cryptography.dbesdk.testserver.server.service.PutItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.PutItemOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.QueryInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.QueryOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.ResolveAuthActionsOperation;
import aws.cryptography.dbesdk.testserver.server.service.ScanInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.ScanOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.TransactGetItemsInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.TransactGetItemsOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.TransactWriteItemsInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.TransactWriteItemsOutputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.UpdateItemInputTransformOperation;
import aws.cryptography.dbesdk.testserver.server.service.UpdateItemOutputTransformOperation;
import software.amazon.smithy.java.server.RequestContext;

/**
 * Answers every operation of the commons model with a {@link GenericServerError}, because the
 * native Java DB-ESDK does not serve it yet.
 *
 * <p>To serve an operation, implement it in its own handler, register that handler in {@link
 * ServerMain} in place of this class, and remove the operation from here. Then mark its feature
 * supported in feature-config.json, so the tests for that feature start running against this
 * server.
 */
final class NotImplementedOperations
    implements BatchExecuteStatementInputTransformOperation,
        BatchExecuteStatementOutputTransformOperation,
        BatchGetItemInputTransformOperation,
        BatchGetItemOutputTransformOperation,
        BatchWriteItemInputTransformOperation,
        BatchWriteItemOutputTransformOperation,
        CreateClientOperation,
        CreateStructuredClientOperation,
        CreateTransformsClientOperation,
        DecryptItemOperation,
        DecryptPathStructureOperation,
        DecryptStructureOperation,
        DeleteItemInputTransformOperation,
        DeleteItemOutputTransformOperation,
        EncryptItemOperation,
        EncryptPathStructureOperation,
        EncryptStructureOperation,
        ExecuteStatementInputTransformOperation,
        ExecuteStatementOutputTransformOperation,
        ExecuteTransactionInputTransformOperation,
        ExecuteTransactionOutputTransformOperation,
        GetEncryptedDataKeyDescriptionOperation,
        GetItemInputTransformOperation,
        GetItemOutputTransformOperation,
        GetNumberOfQueriesOperation,
        PutItemInputTransformOperation,
        PutItemOutputTransformOperation,
        QueryInputTransformOperation,
        QueryOutputTransformOperation,
        ResolveAuthActionsOperation,
        ScanInputTransformOperation,
        ScanOutputTransformOperation,
        TransactGetItemsInputTransformOperation,
        TransactGetItemsOutputTransformOperation,
        TransactWriteItemsInputTransformOperation,
        TransactWriteItemsOutputTransformOperation,
        UpdateItemInputTransformOperation,
        UpdateItemOutputTransformOperation {

  @Override
  public BatchExecuteStatementInputTransformOutput batchExecuteStatementInputTransform(
      BatchExecuteStatementInputTransformInput input, RequestContext context) {
    throw notImplemented("BatchExecuteStatementInputTransform");
  }

  @Override
  public BatchExecuteStatementOutputTransformOutput batchExecuteStatementOutputTransform(
      BatchExecuteStatementOutputTransformInput input, RequestContext context) {
    throw notImplemented("BatchExecuteStatementOutputTransform");
  }

  @Override
  public BatchGetItemInputTransformOutput batchGetItemInputTransform(
      BatchGetItemInputTransformInput input, RequestContext context) {
    throw notImplemented("BatchGetItemInputTransform");
  }

  @Override
  public BatchGetItemOutputTransformOutput batchGetItemOutputTransform(
      BatchGetItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("BatchGetItemOutputTransform");
  }

  @Override
  public BatchWriteItemInputTransformOutput batchWriteItemInputTransform(
      BatchWriteItemInputTransformInput input, RequestContext context) {
    throw notImplemented("BatchWriteItemInputTransform");
  }

  @Override
  public BatchWriteItemOutputTransformOutput batchWriteItemOutputTransform(
      BatchWriteItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("BatchWriteItemOutputTransform");
  }

  @Override
  public CreateClientOutput createClient(CreateClientInput input, RequestContext context) {
    throw notImplemented("CreateClient");
  }

  @Override
  public CreateStructuredClientOutput createStructuredClient(
      CreateStructuredClientInput input, RequestContext context) {
    throw notImplemented("CreateStructuredClient");
  }

  @Override
  public CreateTransformsClientOutput createTransformsClient(
      CreateTransformsClientInput input, RequestContext context) {
    throw notImplemented("CreateTransformsClient");
  }

  @Override
  public DecryptItemOutput decryptItem(DecryptItemInput input, RequestContext context) {
    throw notImplemented("DecryptItem");
  }

  @Override
  public DecryptPathStructureOutput decryptPathStructure(
      DecryptPathStructureInput input, RequestContext context) {
    throw notImplemented("DecryptPathStructure");
  }

  @Override
  public DecryptStructureOutput decryptStructure(
      DecryptStructureInput input, RequestContext context) {
    throw notImplemented("DecryptStructure");
  }

  @Override
  public DeleteItemInputTransformOutput deleteItemInputTransform(
      DeleteItemInputTransformInput input, RequestContext context) {
    throw notImplemented("DeleteItemInputTransform");
  }

  @Override
  public DeleteItemOutputTransformOutput deleteItemOutputTransform(
      DeleteItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("DeleteItemOutputTransform");
  }

  @Override
  public EncryptItemOutput encryptItem(EncryptItemInput input, RequestContext context) {
    throw notImplemented("EncryptItem");
  }

  @Override
  public EncryptPathStructureOutput encryptPathStructure(
      EncryptPathStructureInput input, RequestContext context) {
    throw notImplemented("EncryptPathStructure");
  }

  @Override
  public EncryptStructureOutput encryptStructure(
      EncryptStructureInput input, RequestContext context) {
    throw notImplemented("EncryptStructure");
  }

  @Override
  public ExecuteStatementInputTransformOutput executeStatementInputTransform(
      ExecuteStatementInputTransformInput input, RequestContext context) {
    throw notImplemented("ExecuteStatementInputTransform");
  }

  @Override
  public ExecuteStatementOutputTransformOutput executeStatementOutputTransform(
      ExecuteStatementOutputTransformInput input, RequestContext context) {
    throw notImplemented("ExecuteStatementOutputTransform");
  }

  @Override
  public ExecuteTransactionInputTransformOutput executeTransactionInputTransform(
      ExecuteTransactionInputTransformInput input, RequestContext context) {
    throw notImplemented("ExecuteTransactionInputTransform");
  }

  @Override
  public ExecuteTransactionOutputTransformOutput executeTransactionOutputTransform(
      ExecuteTransactionOutputTransformInput input, RequestContext context) {
    throw notImplemented("ExecuteTransactionOutputTransform");
  }

  @Override
  public GetEncryptedDataKeyDescriptionOutput getEncryptedDataKeyDescription(
      GetEncryptedDataKeyDescriptionInput input, RequestContext context) {
    throw notImplemented("GetEncryptedDataKeyDescription");
  }

  @Override
  public GetItemInputTransformOutput getItemInputTransform(
      GetItemInputTransformInput input, RequestContext context) {
    throw notImplemented("GetItemInputTransform");
  }

  @Override
  public GetItemOutputTransformOutput getItemOutputTransform(
      GetItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("GetItemOutputTransform");
  }

  @Override
  public GetNumberOfQueriesOutput getNumberOfQueries(
      GetNumberOfQueriesInput input, RequestContext context) {
    throw notImplemented("GetNumberOfQueries");
  }

  @Override
  public PutItemInputTransformOutput putItemInputTransform(
      PutItemInputTransformInput input, RequestContext context) {
    throw notImplemented("PutItemInputTransform");
  }

  @Override
  public PutItemOutputTransformOutput putItemOutputTransform(
      PutItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("PutItemOutputTransform");
  }

  @Override
  public QueryInputTransformOutput queryInputTransform(
      QueryInputTransformInput input, RequestContext context) {
    throw notImplemented("QueryInputTransform");
  }

  @Override
  public QueryOutputTransformOutput queryOutputTransform(
      QueryOutputTransformInput input, RequestContext context) {
    throw notImplemented("QueryOutputTransform");
  }

  @Override
  public ResolveAuthActionsOutput resolveAuthActions(
      ResolveAuthActionsInput input, RequestContext context) {
    throw notImplemented("ResolveAuthActions");
  }

  @Override
  public ScanInputTransformOutput scanInputTransform(
      ScanInputTransformInput input, RequestContext context) {
    throw notImplemented("ScanInputTransform");
  }

  @Override
  public ScanOutputTransformOutput scanOutputTransform(
      ScanOutputTransformInput input, RequestContext context) {
    throw notImplemented("ScanOutputTransform");
  }

  @Override
  public TransactGetItemsInputTransformOutput transactGetItemsInputTransform(
      TransactGetItemsInputTransformInput input, RequestContext context) {
    throw notImplemented("TransactGetItemsInputTransform");
  }

  @Override
  public TransactGetItemsOutputTransformOutput transactGetItemsOutputTransform(
      TransactGetItemsOutputTransformInput input, RequestContext context) {
    throw notImplemented("TransactGetItemsOutputTransform");
  }

  @Override
  public TransactWriteItemsInputTransformOutput transactWriteItemsInputTransform(
      TransactWriteItemsInputTransformInput input, RequestContext context) {
    throw notImplemented("TransactWriteItemsInputTransform");
  }

  @Override
  public TransactWriteItemsOutputTransformOutput transactWriteItemsOutputTransform(
      TransactWriteItemsOutputTransformInput input, RequestContext context) {
    throw notImplemented("TransactWriteItemsOutputTransform");
  }

  @Override
  public UpdateItemInputTransformOutput updateItemInputTransform(
      UpdateItemInputTransformInput input, RequestContext context) {
    throw notImplemented("UpdateItemInputTransform");
  }

  @Override
  public UpdateItemOutputTransformOutput updateItemOutputTransform(
      UpdateItemOutputTransformInput input, RequestContext context) {
    throw notImplemented("UpdateItemOutputTransform");
  }

  private static GenericServerError notImplemented(String operation) {
    return GenericServerError.builder()
        .message(operation + " is not implemented by the native Java DB-ESDK test server")
        .build();
  }
}
