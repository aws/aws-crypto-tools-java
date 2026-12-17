// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The header information a path/map operation parsed or produced, returned alongside the structure.
 * Mirrors the Dafny {@code ParsedHeader}, expressed in native types so the pipeline stays MPL-free:
 * {@code algorithmSuite} stands in for the Dafny suite id, and the two contexts capture the
 * version-2 distinction — {@code storedEncryptionContext} is what the header carries, {@code
 * encryptionContext} is the full context the signature was computed over (they differ only when a
 * Required-Encryption-Context CMM held some entries back).
 */
public final class ParsedHeader {
  private final AlgorithmSuite algorithmSuite;
  private final List<EncryptedDataKey> encryptedDataKeys;
  private final Map<String, byte[]> storedEncryptionContext;
  private final Map<String, byte[]> encryptionContext;

  public ParsedHeader(
      AlgorithmSuite algorithmSuite,
      List<EncryptedDataKey> encryptedDataKeys,
      Map<String, byte[]> storedEncryptionContext,
      Map<String, byte[]> encryptionContext) {
    this.algorithmSuite = algorithmSuite;
    this.encryptedDataKeys = encryptedDataKeys;
    this.storedEncryptionContext = storedEncryptionContext;
    this.encryptionContext = encryptionContext;
  }

  public AlgorithmSuite algorithmSuite() {
    return algorithmSuite;
  }

  public List<EncryptedDataKey> encryptedDataKeys() {
    return encryptedDataKeys;
  }

  public Map<String, byte[]> storedEncryptionContext() {
    return storedEncryptionContext;
  }

  public Map<String, byte[]> encryptionContext() {
    return encryptionContext;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof ParsedHeader)) {
      return false;
    }
    ParsedHeader that = (ParsedHeader) other;
    return Objects.equals(algorithmSuite, that.algorithmSuite)
        && Objects.equals(encryptedDataKeys, that.encryptedDataKeys)
        && Objects.equals(storedEncryptionContext, that.storedEncryptionContext)
        && Objects.equals(encryptionContext, that.encryptionContext);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        algorithmSuite, encryptedDataKeys, storedEncryptionContext, encryptionContext);
  }

  @Override
  public String toString() {
    return "ParsedHeader[algorithmSuite="
        + algorithmSuite
        + ", encryptedDataKeys="
        + encryptedDataKeys
        + ", storedEncryptionContext="
        + storedEncryptionContext
        + ", encryptionContext="
        + encryptionContext
        + "]";
  }
}
