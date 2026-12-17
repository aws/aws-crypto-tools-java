// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Objects;

/**
 * A component you implemented that has no resource type of its own: a cryptographic materials
 * manager, an item branch key ID supplier, the cache beacon keys are read through, or the beacon
 * key store when it is asked for its name. A keyring is a {@link KeyringResource}, and a failed
 * beacon key read names the {@link BranchKeyResource}.
 */
public final class CustomComponentResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String name;

  private CustomComponentResource(String name) {
    this.name = name;
  }

  /** The component called {@code name}; throws {@link NullPointerException} if it is null. */
  public static CustomComponentResource of(String name) {
    return new CustomComponentResource(Objects.requireNonNull(name, "name"));
  }

  /**
   * A name for the component, as the failure named it. Where the DB-ESDK names a component itself
   * it uses the component's class name, because the interfaces it implements have no name of their
   * own.
   */
  public String name() {
    return name;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof CustomComponentResource
        && name.equals(((CustomComponentResource) other).name);
  }

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  @Override
  public String toString() {
    return "CustomComponentResource(" + name + ")";
  }
}
