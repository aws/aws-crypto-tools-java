// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.mpl.testserver.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Runs each operation of the commons model on this repository's mpl library.
 *
 * <p>To serve an operation, add a case for its name that reads the request with {@link Cbor},
 * calls the library, and writes the response. Then mark its feature supported in
 * feature-config.json, so the tests for that feature start running against this server.
 */
final class Operations {

  ObjectNode dispatch(String operation, JsonNode request) {
    switch (operation) {
      default:
        throw ModeledError.generic("operation not supported by this server: " + operation);
    }
  }
}
