// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Objects;

/** A keyring, such as a child keyring of a multi keyring, or a keyring you implemented. */
public final class KeyringResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String name;

  private KeyringResource(String name) {
    this.name = name;
  }

  /** The keyring called {@code name}; throws {@link NullPointerException} if it is null. */
  public static KeyringResource of(String name) {
    return new KeyringResource(Objects.requireNonNull(name, "name"));
  }

  /**
   * A name for the keyring, as the failure named it. Where the Material Providers Library names a
   * keyring itself it uses the keyring's class name, because the {@code Keyring} interface has no
   * name of its own.
   */
  public String name() {
    return name;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof KeyringResource && name.equals(((KeyringResource) other).name);
  }

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  @Override
  public String toString() {
    return "KeyringResource(" + name + ")";
  }
}
