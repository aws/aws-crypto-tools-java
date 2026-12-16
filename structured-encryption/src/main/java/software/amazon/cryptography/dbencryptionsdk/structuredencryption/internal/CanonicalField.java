// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;

/**
 * A field paired with its canonical path, original path, and crypto action, in
 * canonical-sorted order (Util.dfy {@code CanonCryptoItem}; SortCanon.dfy). The
 * canonical path is precomputed once and reused as both the sort key and the
 * footer canonical-field prefix; the original path is kept to reconstruct the
 * output item.
 */
public record CanonicalField(
  byte[] canonicalPath,
  Path originalKey,
  Terminal data,
  CryptoAction action
) {}
