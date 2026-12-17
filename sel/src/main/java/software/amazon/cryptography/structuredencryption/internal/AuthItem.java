// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

/**
 * A field to decrypt: its path, value, and authenticate action (StructuredEncryption.smithy {@code
 * AuthItem}). The caller only states SIGN vs DO_NOT_SIGN; the actual crypto action is recovered
 * from the header legend.
 */
public final class AuthItem {
  private final Path key;
  private final Terminal data;
  private final AuthenticateAction action;

  public AuthItem(Path key, Terminal data, AuthenticateAction action) {
    this.key = key;
    this.data = data;
    this.action = action;
  }

  public Path key() {
    return key;
  }

  public Terminal data() {
    return data;
  }

  public AuthenticateAction action() {
    return action;
  }
}
