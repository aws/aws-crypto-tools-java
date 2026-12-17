// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Objects;

/**
 * A DynamoDB table configured for encryption, such as the table whose configuration holds a failing
 * partition selector.
 */
public final class EncryptedTableResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String name;

  private EncryptedTableResource(String name) {
    this.name = name;
  }

  /**
   * The encrypted table named {@code tableName}; throws {@link NullPointerException} if it is null.
   */
  public static EncryptedTableResource of(String tableName) {
    return new EncryptedTableResource(Objects.requireNonNull(tableName, "tableName"));
  }

  /** The table name, as the request and the table configuration name it. */
  public String name() {
    return name;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof EncryptedTableResource
        && name.equals(((EncryptedTableResource) other).name);
  }

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  @Override
  public String toString() {
    return "EncryptedTableResource(" + name + ")";
  }
}
