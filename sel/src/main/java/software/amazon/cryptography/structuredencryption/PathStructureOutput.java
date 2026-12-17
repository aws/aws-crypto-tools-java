// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption;

import java.util.List;
import java.util.Objects;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.ParsedHeader;

/**
 * The output of a path operation: the resulting Crypto List (encrypted or decrypted, per the
 * operation) and the {@link ParsedHeader} it produced or parsed. The Dafny path outputs carry no
 * crypto schema — that is a map-operation output (see {@link MapStructureOutput}).
 */
public final class PathStructureOutput {
  private final List<CryptoItem> structure;
  private final ParsedHeader parsedHeader;

  public PathStructureOutput(List<CryptoItem> structure, ParsedHeader parsedHeader) {
    this.structure = structure;
    this.parsedHeader = parsedHeader;
  }

  public List<CryptoItem> structure() {
    return structure;
  }

  public ParsedHeader parsedHeader() {
    return parsedHeader;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof PathStructureOutput)) {
      return false;
    }
    PathStructureOutput that = (PathStructureOutput) other;
    return Objects.equals(structure, that.structure)
        && Objects.equals(parsedHeader, that.parsedHeader);
  }

  @Override
  public int hashCode() {
    return Objects.hash(structure, parsedHeader);
  }

  @Override
  public String toString() {
    return "PathStructureOutput[structure=" + structure + ", parsedHeader=" + parsedHeader + "]";
  }
}
