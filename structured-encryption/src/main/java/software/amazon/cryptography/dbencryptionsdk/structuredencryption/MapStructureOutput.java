// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption;

import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.ParsedHeader;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;

/**
 * The output of a map operation: the resulting structured-data map (encrypted or
 * decrypted), the {@code cryptoSchema} recovered by splitting the result, and the
 * {@link ParsedHeader}. The schema maps each authenticated field to its Crypto
 * Action — every field except DO_NOTHING ones — so a decrypt caller learns the
 * action each field was actually processed under (StructuredEncryption.smithy
 * {@code DecryptStructureOutput}).
 */
public record MapStructureOutput(
  Map<String, Terminal> structure,
  Map<String, CryptoAction> cryptoSchema,
  ParsedHeader parsedHeader
) {}
