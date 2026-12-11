// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.Objects;

/** A keyring, such as a child keyring of a multi keyring that failed. */
public final class KeyringResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String name;

  private KeyringResource(String name) {
    this.name = name;
  }

  /** A keyring called {@code name}; throws {@link NullPointerException} if it is null. */
  public static KeyringResource of(String name) {
    return new KeyringResource(Objects.requireNonNull(name, "name"));
  }

  /**
   * A name for the keyring. Where this library names a keyring it uses the keyring's class name,
   * because the {@code Keyring} interface has no name of its own.
   */
  public String name() {
    return name;
  }

  @Override
  public ResourceType type() {
    return ResourceType.KEYRING;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof KeyringResource && name.equals(((KeyringResource) o).name);
  }

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  @Override
  public String toString() {
    return "keyring " + name;
  }
}
