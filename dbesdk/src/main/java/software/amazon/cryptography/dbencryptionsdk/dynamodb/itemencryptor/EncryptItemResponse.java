// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;

/** The result of {@link DynamoDbItemEncryptor#encryptItem(Map)}. */
public final class EncryptItemResponse {

  private final Map<String, AttributeValue> encryptedItem;
  private final ParsedHeader parsedHeader;

  EncryptItemResponse(Map<String, AttributeValue> encryptedItem, ParsedHeader parsedHeader) {
    this.encryptedItem = Collections.unmodifiableMap(encryptedItem);
    this.parsedHeader = parsedHeader;
  }

  /** The item to write: encrypted attributes replaced, plus the header and footer attributes. */
  public Map<String, AttributeValue> encryptedItem() {
    return encryptedItem;
  }

  /**
   * The item's header; empty when the item passed through as plaintext under the plaintext policy.
   */
  public Optional<ParsedHeader> parsedHeader() {
    return Optional.ofNullable(parsedHeader);
  }
}
