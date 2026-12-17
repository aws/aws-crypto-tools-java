// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;

/** The result of {@link DynamoDbItemEncryptor#decryptItem(Map)}. */
public final class DecryptItemResponse {

  private final Map<String, AttributeValue> plaintextItem;
  private final ParsedHeader parsedHeader;

  DecryptItemResponse(Map<String, AttributeValue> plaintextItem, ParsedHeader parsedHeader) {
    this.plaintextItem = Collections.unmodifiableMap(plaintextItem);
    this.parsedHeader = parsedHeader;
  }

  /** The decrypted item, without the header and footer attributes. */
  public Map<String, AttributeValue> plaintextItem() {
    return plaintextItem;
  }

  /**
   * The item's header; empty when the item passed through as plaintext under the plaintext policy.
   */
  public Optional<ParsedHeader> parsedHeader() {
    return Optional.ofNullable(parsedHeader);
  }
}
