// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.io.Serializable;

/**
 * What a failure is about, returned by {@link MaterialProvidersException#resource()}. The
 * subclasses are this package's own; their details are read through accessors, so a later release
 * can add details and types.
 */
public abstract class Resource implements Serializable {

  private static final long serialVersionUID = 1L;

  // Package-private: only this package defines resource types.
  Resource() {}

  public abstract ResourceType type();

  /**
   * Names the resource for messages and logs, for example {@code KMS key arn:aws:kms:...}:
   * identifiers only, never data values.
   */
  @Override
  public abstract String toString();
}
