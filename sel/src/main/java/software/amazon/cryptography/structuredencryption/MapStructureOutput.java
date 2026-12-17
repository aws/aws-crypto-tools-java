// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption;

import java.util.Map;
import java.util.Objects;
import software.amazon.cryptography.structuredencryption.internal.ParsedHeader;
import software.amazon.cryptography.structuredencryption.internal.Terminal;

/**
 * The output of a map operation: the resulting structured-data map (encrypted or decrypted), the
 * {@code cryptoSchema} recovered by splitting the result, and the {@link ParsedHeader}. The schema
 * maps each authenticated field to its Crypto Action — every field except DO_NOTHING ones — so a
 * decrypt caller learns the action each field was actually processed under
 * (StructuredEncryption.smithy {@code DecryptStructureOutput}).
 */
public final class MapStructureOutput {
  private final Map<String, Terminal> structure;
  private final Map<String, CryptoAction> cryptoSchema;
  private final ParsedHeader parsedHeader;

  public MapStructureOutput(
      Map<String, Terminal> structure,
      Map<String, CryptoAction> cryptoSchema,
      ParsedHeader parsedHeader) {
    this.structure = structure;
    this.cryptoSchema = cryptoSchema;
    this.parsedHeader = parsedHeader;
  }

  public Map<String, Terminal> structure() {
    return structure;
  }

  public Map<String, CryptoAction> cryptoSchema() {
    return cryptoSchema;
  }

  public ParsedHeader parsedHeader() {
    return parsedHeader;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof MapStructureOutput)) {
      return false;
    }
    MapStructureOutput that = (MapStructureOutput) other;
    return Objects.equals(structure, that.structure)
        && Objects.equals(cryptoSchema, that.cryptoSchema)
        && Objects.equals(parsedHeader, that.parsedHeader);
  }

  @Override
  public int hashCode() {
    return Objects.hash(structure, cryptoSchema, parsedHeader);
  }

  @Override
  public String toString() {
    return "MapStructureOutput[structure="
        + structure
        + ", cryptoSchema="
        + cryptoSchema
        + ", parsedHeader="
        + parsedHeader
        + "]";
  }
}
