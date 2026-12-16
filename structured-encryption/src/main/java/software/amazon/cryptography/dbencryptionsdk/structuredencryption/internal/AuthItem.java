// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/**
 * A field to decrypt: its path, value, and authenticate action
 * (StructuredEncryption.smithy {@code AuthItem}). The caller only states SIGN vs
 * DO_NOT_SIGN; the actual crypto action is recovered from the header legend.
 */
public record AuthItem(Path key, Terminal data, AuthenticateAction action) {}
