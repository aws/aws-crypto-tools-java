// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.Objects;

/** A branch key in a key store. */
public final class BranchKeyResource extends Resource {

  private static final long serialVersionUID = 1L;

  private final String id;

  private BranchKeyResource(String id) {
    this.id = id;
  }

  /**
   * The branch key with ID {@code branchKeyId}; throws {@link NullPointerException} if it is null.
   */
  public static BranchKeyResource of(String branchKeyId) {
    return new BranchKeyResource(Objects.requireNonNull(branchKeyId, "branchKeyId"));
  }

  /** The branch key ID. */
  public String id() {
    return id;
  }

  @Override
  public ResourceType type() {
    return ResourceType.BRANCH_KEY;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof BranchKeyResource && id.equals(((BranchKeyResource) o).id);
  }

  @Override
  public int hashCode() {
    return id.hashCode();
  }

  @Override
  public String toString() {
    return "branch key " + id;
  }
}
