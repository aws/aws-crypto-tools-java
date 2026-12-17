// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.util.Objects;

/** A KMS key, named the way the keyring or key store named it in its call to AWS KMS. */
public final class KmsKeyResource extends Resource {

  private static final long serialVersionUID = 1L;

  // arn:partition:kms:region:account:resource
  private static final int ARN_REGION_INDEX = 3;

  private final String keyId;
  private final String region;

  private KmsKeyResource(String keyId, String region) {
    this.keyId = keyId;
    this.region = region;
  }

  /**
   * The key named by {@code keyId}: a key ARN, an alias ARN, a bare key ID or an alias name. Throws
   * {@link NullPointerException} if it is null.
   */
  public static KmsKeyResource of(String keyId) {
    Objects.requireNonNull(keyId, "keyId");
    return new KmsKeyResource(keyId, regionOf(keyId));
  }

  private static String regionOf(String keyId) {
    if (!keyId.startsWith("arn:")) {
      return null;
    }
    String[] parts = keyId.split(":", ARN_REGION_INDEX + 2);
    return parts.length > ARN_REGION_INDEX + 1 && !parts[ARN_REGION_INDEX].isEmpty()
        ? parts[ARN_REGION_INDEX]
        : null;
  }

  /** The key ARN, alias ARN, key ID or alias name, as passed to AWS KMS. */
  public String keyId() {
    return keyId;
  }

  /** The Region from {@link #keyId()}; null when it is not an ARN or its ARN names no Region. */
  public String region() {
    return region;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof KmsKeyResource && keyId.equals(((KmsKeyResource) other).keyId);
  }

  @Override
  public int hashCode() {
    return keyId.hashCode();
  }

  @Override
  public String toString() {
    return "KmsKeyResource(" + keyId + ")";
  }
}
