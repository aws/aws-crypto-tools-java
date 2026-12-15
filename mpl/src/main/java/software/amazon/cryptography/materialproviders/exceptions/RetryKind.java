// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/** How to back off before retrying a retryable failure. A later release may add kinds. */
public enum RetryKind {
  /** A service or the materials cache asked the caller to slow down; reduce the request rate. */
  THROTTLING,
  /** A timeout, a connection failure, or a service error AWS documents as transient; retry soon. */
  TRANSIENT,
  /** Any other server-side failure; back off further. */
  SERVER,
}
