// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.mpl.testserver.server;

import aws.cryptography.mpl.testserver.server.service.MPLTestServer;
import java.net.URI;
import software.amazon.smithy.java.server.Server;

/**
 * The rpcv2Cbor HTTP server that the commons MPL test server tests call for the native Java MPL.
 * It binds loopback only, because plaintext data keys and key material cross this connection.
 */
public final class ServerMain {

  private static final int DEFAULT_PORT = 8106;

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
    System.out.println("MPL TestServer (java-native) listening on http://127.0.0.1:" + port);
    Thread.currentThread().join();
  }

  static MPLTestServer service() {
    NotImplementedOperations notImplemented = new NotImplementedOperations();
    return MPLTestServer.builder()
        .addCreateAwsKmsHierarchicalKeyringOperation(notImplemented)
        .addCreateCryptographicMaterialsCacheOperation(notImplemented)
        .addCreateDefaultCmmOperation(notImplemented)
        .addCreateKeyStoreClientOperation(notImplemented)
        .addCreateRawAesKeyringOperation(notImplemented)
        .addCreateStaticKeyringOperation(notImplemented)
        .addDecryptMaterialsOperation(notImplemented)
        .addGetEncryptionMaterialsOperation(notImplemented)
        .addInitializeDecryptionMaterialsOperation(notImplemented)
        .addInitializeEncryptionMaterialsOperation(notImplemented)
        .addOnDecryptOperation(notImplemented)
        .addOnEncryptOperation(notImplemented)
        .build();
  }
}
