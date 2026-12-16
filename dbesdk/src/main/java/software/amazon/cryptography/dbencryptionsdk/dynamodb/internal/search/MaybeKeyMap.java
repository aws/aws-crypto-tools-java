// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import java.util.Objects;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * The outcome of resolving beacon HMAC keys (Dafny {@code MaybeKeyMap}): the per-beacon
 * keys ({@link Keys}), the keyless path where beacons are computed as plaintext
 * ({@link DontUseKeys}, the "naked" value), or a query-planning marker that a key id is
 * required but not yet resolved ({@link ShouldHaveKeys}).
 */
public abstract class MaybeKeyMap {
  // Package-private: the subtypes in this package are the only ones.
  MaybeKeyMap() {}

  public static final class Keys extends MaybeKeyMap {
    private final Map<String, byte[]> keys;

    public Keys(Map<String, byte[]> keys) {
      keys = ImmutableCopies.map(keys);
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

  public static final class DontUseKeys extends MaybeKeyMap {

    public DontUseKeys() {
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

  public static final class ShouldHaveKeys extends MaybeKeyMap {

    public ShouldHaveKeys() {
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
