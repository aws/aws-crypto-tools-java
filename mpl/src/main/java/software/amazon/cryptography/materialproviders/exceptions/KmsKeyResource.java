// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.util.Objects;

/** A KMS key, named the way the keyring or key store named it in its call to AWS KMS. */
public final class KmsKeyResource implements Resource {

  private static final long serialVersionUID = 1L;
  // arn:partition:kms:region:account:resource
  private static final int ARN_REGION_INDEX = 3;

  private final String arn;
  private final String region;

  private KmsKeyResource(String arn, String region) {
    this.arn = arn;
    this.region = region;
  }

  /**
   * The key named by {@code keyIdentifier}: a key ARN, an alias ARN, a bare key ID or an alias name.
   * Throws {@link NullPointerException} if it is null.
   */
  public static KmsKeyResource of(String keyIdentifier) {
    Objects.requireNonNull(keyIdentifier, "keyIdentifier");
    return new KmsKeyResource(keyIdentifier, regionOf(keyIdentifier));
  }

  private static String regionOf(String identifier) {
    if (!identifier.startsWith("arn:")) {
      return null;
    }
    String[] parts = identifier.split(":", ARN_REGION_INDEX + 2);
    return parts.length > ARN_REGION_INDEX + 1 && !parts[ARN_REGION_INDEX].isEmpty() ? parts[ARN_REGION_INDEX] : null;
  }

  /** The key identifier as passed to AWS KMS. An ARN for a configured key ARN; otherwise the alias or key ID as given. */
  public String arn() {
    return arn;
  }

  /** The Region from {@link #arn()}, or null when it is not an ARN (an alias name or a bare key ID). */
  public String region() {
    return region;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof KmsKeyResource && arn.equals(((KmsKeyResource) o).arn);
  }

  @Override
  public int hashCode() {
    return arn.hashCode();
  }

  @Override
  public String toString() {
    return "KmsKeyResource(" + arn + ")";
  }
}
