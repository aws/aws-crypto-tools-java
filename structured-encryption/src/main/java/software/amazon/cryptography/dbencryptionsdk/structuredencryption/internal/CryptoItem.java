// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;

/** A field to encrypt: its path, value, and crypto action (StructuredEncryption.smithy {@code CryptoItem}). */
public record CryptoItem(Path key, Terminal data, CryptoAction action) {}
