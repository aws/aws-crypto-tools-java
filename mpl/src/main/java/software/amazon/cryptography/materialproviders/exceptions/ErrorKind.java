// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

/**
 * What a caller should do about a failure. Each kind has exactly one exception class. A later
 * release may add kinds, so a {@code switch} over a kind needs a {@code default} branch.
 */
public enum ErrorKind {
  /** An argument or configuration value is invalid; fix the input. */
  VALIDATION,
  /**
   * A keyring, cryptographic materials manager, or key store produced inconsistent materials; fix
   * the component or record.
   */
  INVALID_MATERIALS,
  /** The encryption context supplied on decrypt does not match the message. */
  ENCRYPTION_CONTEXT_MISMATCH,
  /** None of the message's data keys belongs to this keyring. */
  NO_MATCHING_DATA_KEY,
  /**
   * The data failed a cryptographic check or is malformed: it was changed or corrupted, or the key
   * is wrong.
   */
  CRYPTOGRAPHIC,
  /** AWS refused the caller's credentials or permissions. */
  ACCESS_DENIED,
  /** A KMS key, table, or branch key does not exist. */
  RESOURCE_NOT_FOUND,
  /** AWS or the materials cache asked the caller to slow down. */
  THROTTLING,
  /** A write conflicted with the current state of the resource. */
  CONFLICT,
  /** AWS failed, or returned a response the library could not use. */
  SERVICE,
  /** The request was not sent, or no response arrived. */
  DISPATCH,
  /**
   * A component the customer implemented threw an exception that is neither a library nor an AWS
   * SDK exception.
   */
  CUSTOM_COMPONENT,
  /** A bug in the library: an internal invariant failed. */
  INTERNAL,
}
