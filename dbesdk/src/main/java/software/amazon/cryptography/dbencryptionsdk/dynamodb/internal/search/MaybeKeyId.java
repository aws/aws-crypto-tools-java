// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

/**
 * Whether a beacon-key id is available for retrieval (Dafny {@code MaybeKeyId}). A query against a
 * multi-tenant key store may know the id ({@link Explicit}), know one is required but not yet have
 * it during query planning ({@link ShouldHave}), or be a single-tenant context where no id is
 * allowed ({@link DontUse}).
 */
public abstract class MaybeKeyId {
  // Package-private: the subtypes in this package are the only ones.
  MaybeKeyId() {}

  public static final class Explicit extends MaybeKeyId {
    private final String id;

    public Explicit(String id) {
      this.id = id;
    }

    public String id() {
      return id;
    }
  }

  public static final class DontUse extends MaybeKeyId {

    public DontUse() {}
  }

  public static final class ShouldHave extends MaybeKeyId {

    public ShouldHave() {}
  }
}
