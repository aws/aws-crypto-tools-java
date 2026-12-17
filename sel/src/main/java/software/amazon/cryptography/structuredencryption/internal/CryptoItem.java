// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * A field to encrypt: its path, value, and crypto action (StructuredEncryption.smithy {@code
 * CryptoItem}).
 */
public final class CryptoItem {
  private final Path key;
  private final Terminal data;
  private final CryptoAction action;

  public CryptoItem(Path key, Terminal data, CryptoAction action) {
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

  public CryptoAction action() {
    return action;
  }
}
