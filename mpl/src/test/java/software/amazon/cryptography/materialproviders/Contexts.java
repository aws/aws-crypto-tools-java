// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import java.util.HashMap;
import java.util.Map;

/** Builds encryption contexts in tests. */
final class Contexts {

  private Contexts() {}

  /** A context from alternating keys and values. */
  static EncryptionContext of(String... keysAndValues) {
    Map<String, String> pairs = new HashMap<>();
    for (int i = 0; i < keysAndValues.length; i += 2) {
      pairs.put(keysAndValues[i], keysAndValues[i + 1]);
    }
    return EncryptionContext.fromMap(pairs);
  }
}
