// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import java.util.Objects;

/**
 * The outcome of resolving beacon HMAC keys (Dafny {@code MaybeKeyMap}): the per-beacon
 * keys ({@link Keys}), the keyless path where beacons are computed as plaintext
 * ({@link DontUseKeys}, the "naked" value), or a query-planning marker that a key id is
 * required but not yet resolved ({@link ShouldHaveKeys}).
 */
public sealed interface MaybeKeyMap
  permits
    MaybeKeyMap.Keys, MaybeKeyMap.DontUseKeys, MaybeKeyMap.ShouldHaveKeys {
  static final class Keys implements MaybeKeyMap {
    private final Map<String, byte[]> keys;

    public Keys(Map<String, byte[]> keys) {
      keys = Map.copyOf(keys);
      this.keys = keys;
    }

    public Map<String, byte[]> keys() {
      return keys;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Keys)) {
        return false;
      }
      Keys that = (Keys) other;
      return Objects.equals(keys, that.keys);
    }

    @Override
    public int hashCode() {
      return Objects.hash(keys);
    }

    @Override
    public String toString() {
      return "Keys[keys=" + keys + "]";
    }
  }

  static final class DontUseKeys implements MaybeKeyMap {

    DontUseKeys() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof DontUseKeys)) {
        return false;
      }
      return true;
    }

    @Override
    public int hashCode() {
      return Objects.hash();
    }

    @Override
    public String toString() {
      return "DontUseKeys[]";
    }
  }

  static final class ShouldHaveKeys implements MaybeKeyMap {

    ShouldHaveKeys() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof ShouldHaveKeys)) {
        return false;
      }
      return true;
    }

    @Override
    public int hashCode() {
      return Objects.hash();
    }

    @Override
    public String toString() {
      return "ShouldHaveKeys[]";
    }
  }
}
