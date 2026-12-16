// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.Objects;

/** The DynamoDB table that holds a key store. */
public final class KeyStoreTableResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String name;

  private KeyStoreTableResource(String name) {
    this.name = name;
  }

  /**
   * The key store table named {@code tableName}; throws {@link NullPointerException} if it is null.
   */
  public static KeyStoreTableResource of(String tableName) {
    return new KeyStoreTableResource(Objects.requireNonNull(tableName, "tableName"));
  }

  /** The table name, as configured on the key store. */
  public String name() {
    return name;
  }

  @Override
  public ResourceType type() {
    return ResourceType.DYNAMODB_TABLE;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof KeyStoreTableResource && name.equals(((KeyStoreTableResource) o).name);
  }

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  @Override
  public String toString() {
    return "DynamoDB table " + name;
  }
}
