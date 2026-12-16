// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/**
 * A field in canonical form on the decrypt path, before the header legend has
 * resolved its crypto action (Util.dfy {@code CanonAuthItem}; Canonize.dfy).
 * Sorted by {@code canonicalPath}, then walked against the legend to produce
 * {@link CanonicalField}s.
 */
public record CanonicalAuthField(
  byte[] canonicalPath,
  Path originalKey,
  Terminal data,
  AuthenticateAction action
) {}
