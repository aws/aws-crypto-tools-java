// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Objects;

/**
 * Whether a beacon-key id is available for retrieval (Dafny {@code MaybeKeyId}). A query
 * against a multi-tenant key store may know the id ({@link Explicit}), know one is required
 * but not yet have it during query planning ({@link ShouldHave}), or be a single-tenant
 * context where no id is allowed ({@link DontUse}).
 */
public sealed interface MaybeKeyId
  permits MaybeKeyId.Explicit, MaybeKeyId.DontUse, MaybeKeyId.ShouldHave {
  static final class Explicit implements MaybeKeyId {
    private final String id;

    Explicit(String id) {
      this.id = id;
    }

    public String id() {
      return id;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Explicit)) {
        return false;
      }
      Explicit that = (Explicit) other;
      return Objects.equals(id, that.id);
    }

    @Override
    public int hashCode() {
      return Objects.hash(id);
    }

    @Override
    public String toString() {
      return "Explicit[id=" + id + "]";
    }
  }

  static final class DontUse implements MaybeKeyId {

    DontUse() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof DontUse)) {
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
      return "DontUse[]";
    }
  }

  static final class ShouldHave implements MaybeKeyId {

    ShouldHave() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof ShouldHave)) {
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
      return "ShouldHave[]";
    }
  }
}
