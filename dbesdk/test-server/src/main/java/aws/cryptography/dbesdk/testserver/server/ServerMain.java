// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server;

import aws.cryptography.dbesdk.testserver.server.service.DBESDKTestServer;
import java.net.URI;
import software.amazon.smithy.java.server.Server;

/**
 * The rpcv2Cbor HTTP server that the commons DB-ESDK test server tests call for the native Java
 * DB-ESDK. It binds loopback only, because plaintext items and key material cross this connection.
 */
public final class ServerMain {

  private static final int DEFAULT_PORT = 8104;

  private ServerMain() {}

  public static void main(String[] args) throws InterruptedException {
    int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
    Server server =
        Server.builder()
            .endpoints(URI.create("http://127.0.0.1:" + port))
            .addService(service())
            .build();
    Runtime.getRuntime().addShutdownHook(new Thread(() -> server.shutdown().join()));
    server.start();
    System.out.println("DB-ESDK TestServer (java-native) listening on http://127.0.0.1:" + port);
    Thread.currentThread().join();
  }

  static DBESDKTestServer service() {
    NotImplementedOperations notImplemented = new NotImplementedOperations();
    return DBESDKTestServer.builder()
        .addBatchExecuteStatementInputTransformOperation(notImplemented)
        .addBatchExecuteStatementOutputTransformOperation(notImplemented)
        .addBatchGetItemInputTransformOperation(notImplemented)
        .addBatchGetItemOutputTransformOperation(notImplemented)
        .addBatchWriteItemInputTransformOperation(notImplemented)
        .addBatchWriteItemOutputTransformOperation(notImplemented)
        .addCreateClientOperation(notImplemented)
        .addCreateStructuredClientOperation(notImplemented)
        .addCreateTransformsClientOperation(notImplemented)
        .addDecryptItemOperation(notImplemented)
        .addDecryptPathStructureOperation(notImplemented)
        .addDecryptStructureOperation(notImplemented)
        .addDeleteItemInputTransformOperation(notImplemented)
        .addDeleteItemOutputTransformOperation(notImplemented)
        .addEncryptItemOperation(notImplemented)
        .addEncryptPathStructureOperation(notImplemented)
        .addEncryptStructureOperation(notImplemented)
        .addExecuteStatementInputTransformOperation(notImplemented)
        .addExecuteStatementOutputTransformOperation(notImplemented)
        .addExecuteTransactionInputTransformOperation(notImplemented)
        .addExecuteTransactionOutputTransformOperation(notImplemented)
        .addGetEncryptedDataKeyDescriptionOperation(notImplemented)
        .addGetItemInputTransformOperation(notImplemented)
        .addGetItemOutputTransformOperation(notImplemented)
        .addGetNumberOfQueriesOperation(notImplemented)
        .addPutItemInputTransformOperation(notImplemented)
        .addPutItemOutputTransformOperation(notImplemented)
        .addQueryInputTransformOperation(notImplemented)
        .addQueryOutputTransformOperation(notImplemented)
        .addResolveAuthActionsOperation(notImplemented)
        .addScanInputTransformOperation(notImplemented)
        .addScanOutputTransformOperation(notImplemented)
        .addTransactGetItemsInputTransformOperation(notImplemented)
        .addTransactGetItemsOutputTransformOperation(notImplemented)
        .addTransactWriteItemsInputTransformOperation(notImplemented)
        .addTransactWriteItemsOutputTransformOperation(notImplemented)
        .addUpdateItemInputTransformOperation(notImplemented)
        .addUpdateItemOutputTransformOperation(notImplemented)
        .build();
  }
}
