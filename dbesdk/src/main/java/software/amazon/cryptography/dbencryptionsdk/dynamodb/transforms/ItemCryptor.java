// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.Map;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;

/**
 * The per-table item encrypt/decrypt capability the transforms middleware composes over, mirroring
 * the Dafny {@code itemEncryptor.EncryptItem} / {@code .DecryptItem} call site.
 *
 * <p>The builder supplies one over the table's {@code DynamoDbItemEncryptor}; tests supply their
 * own. A failure is raised as an unchecked exception; the transforms middleware lets it propagate.
 */
interface ItemCryptor {
  /**
   * An encrypted or decrypted item and its header. The header is empty when the item passed through
   * as plaintext under the table's plaintext policy; a multi-tenant table reads its data keys.
   */
  static final class Result {
    private final Map<String, AttributeValue> item;
    private final Optional<ParsedHeader> parsedHeader;

    public Result(Map<String, AttributeValue> item, Optional<ParsedHeader> parsedHeader) {
      this.item = item;
      this.parsedHeader = parsedHeader;
    }

    public Map<String, AttributeValue> item() {
      return item;
    }

    public Optional<ParsedHeader> parsedHeader() {
      return parsedHeader;
    }
  }

  /** Encrypt a plaintext DynamoDB item into its encrypted form. */
  Result encryptItem(Map<String, AttributeValue> plaintextItem);

  /** Decrypt an encrypted DynamoDB item back to plaintext. */
  Result decryptItem(Map<String, AttributeValue> encryptedItem);
}
