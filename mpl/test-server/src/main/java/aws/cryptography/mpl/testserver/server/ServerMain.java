// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.mpl.testserver.server;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.concurrent.Executors;

/**
 * The rpcv2Cbor HTTP server that the commons MPL test server tests call for the native Java MPL.
 * It binds loopback only, because unwrapped data keys cross this connection.
 *
 * <p>Each request names one operation of the commons model, mpl-test-server.smithy. {@link
 * Operations} runs it on this repository's mpl library and returns the response.
 */
public final class ServerMain {

  private static final String SERVICE = "MPLTestServer";
  private static final String PROTOCOL = "rpc-v2-cbor";
  private static final String CONTENT_TYPE = "application/cbor";
  private static final int DEFAULT_PORT = 8106;

  private final Operations operations = new Operations();

  public static void main(String[] args) throws IOException, InterruptedException {
    int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
    ServerMain server = new ServerMain();
    HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
    http.createContext("/", server::handle);
    http.setExecutor(Executors.newFixedThreadPool(4));
    http.start();
    System.out.println("MPL TestServer (java-native) listening on http://127.0.0.1:" + port);
    Thread.currentThread().join();
  }

  private void handle(HttpExchange exchange) throws IOException {
    try {
      byte[] body = exchange.getRequestBody().readAllBytes();
      try {
        String operation = route(exchange.getRequestURI().getPath());
        requireHeaders(exchange);
        ObjectNode response = operations.dispatch(operation, Cbor.decode(body));
        write(exchange, 200, Cbor.encode(response));
      } catch (ModeledError e) {
        writeError(exchange, e);
      } catch (RuntimeException e) {
        if (isMplError(e)) {
          writeError(exchange, ModeledError.mpl(messageOf(e)));
        } else {
          writeError(exchange, ModeledError.crash(e));
        }
      } catch (Error e) {
        // For example a StackOverflowError.
        writeError(exchange, ModeledError.crash(e));
      }
    } finally {
      exchange.close();
    }
  }

  private static String route(String path) {
    String[] parts = path.split("/");
    if (parts.length != 5 || !"service".equals(parts[1]) || !"operation".equals(parts[3])) {
      throw ModeledError.generic("unexpected path: " + path);
    }
    if (!SERVICE.equals(parts[2])) {
      throw ModeledError.generic("unknown service: " + parts[2] + "; expected " + SERVICE);
    }
    return parts[4];
  }

  private static void requireHeaders(HttpExchange exchange) {
    String protocol = exchange.getRequestHeaders().getFirst("smithy-protocol");
    if (!PROTOCOL.equals(protocol)) {
      throw ModeledError.generic("missing or invalid smithy-protocol header; expected " + PROTOCOL);
    }
    String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
    if (!CONTENT_TYPE.equals(contentType)) {
      throw ModeledError.generic("missing or invalid content-type; expected " + CONTENT_TYPE);
    }
  }

  private static void write(HttpExchange exchange, int status, byte[] body) throws IOException {
    exchange.getResponseHeaders().set("smithy-protocol", PROTOCOL);
    exchange.getResponseHeaders().set("Content-Type", CONTENT_TYPE);
    exchange.sendResponseHeaders(status, body.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(body);
    }
  }

  private static void writeError(HttpExchange exchange, ModeledError error) throws IOException {
    ObjectNode body = Cbor.object();
    body.put("__type", error.typeId());
    body.put("message", error.getMessage() == null ? "" : error.getMessage());
    write(exchange, 400, Cbor.encode(body));
  }

  /**
   * Whether the MPL raised this on purpose: one of its own exceptions, such as a
   * ValidationException, or an exception from an AWS SDK client it called. Anything else, such as
   * a NullPointerException, is a crash.
   */
  private static boolean isMplError(RuntimeException e) {
    String type = e.getClass().getName();
    return type.startsWith("software.amazon.cryptography.")
        || type.startsWith("software.amazon.awssdk.");
  }

  private static String messageOf(RuntimeException e) {
    return e.getMessage() == null ? e.toString() : e.getMessage();
  }
}
