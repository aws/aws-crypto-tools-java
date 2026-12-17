// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * The outcome of resolving beacon HMAC keys (Dafny {@code MaybeKeyMap}): the per-beacon keys
 * ({@link Keys}), the keyless path where beacons are computed as plaintext ({@link DontUseKeys},
 * the "naked" value), or a query-planning marker that a key id is required but not yet resolved
 * ({@link ShouldHaveKeys}).
 */
public abstract class MaybeKeyMap {
  // Package-private: the subtypes in this package are the only ones.
  MaybeKeyMap() {}

  public static final class Keys extends MaybeKeyMap {
    private final Map<String, byte[]> keys;

    public Keys(Map<String, byte[]> keys) {
      this.keys = ImmutableCopies.map(keys);
    }

    public Map<String, byte[]> keys() {
      return keys;
    }
  }

  public static final class DontUseKeys extends MaybeKeyMap {

    public DontUseKeys() {}
  }

  public static final class ShouldHaveKeys extends MaybeKeyMap {

    public ShouldHaveKeys() {}
  }
}
