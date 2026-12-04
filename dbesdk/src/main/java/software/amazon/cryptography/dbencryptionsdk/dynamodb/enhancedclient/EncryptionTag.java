// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

import java.util.Collections;
import java.util.function.Consumer;
import software.amazon.awssdk.enhanced.dynamodb.AttributeValueType;
import software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTag;
import software.amazon.awssdk.enhanced.dynamodb.mapper.StaticTableMetadata;

/**
 * Records an attribute's name in the table metadata under one custom-metadata key per action, the
 * same keys the Dafny-era Java enhanced-client support used, so {@link EnhancedClientSchemas} can
 * read them back.
 */
abstract class EncryptionTag implements StaticAttributeTag {

  // "SortOnly" is the Dafny-era Java value (SignOnlyTag.CUSTOM_DDB_ENCRYPTION_SIGN_ONLY_PREFIX), kept
  // so a schema tagged with the same key reads the same way.
  static final String SIGN_ONLY_KEY = "DynamoDbEncryption:SortOnly";
  static final String SIGN_AND_INCLUDE_KEY =
    "DynamoDbEncryption:SignAndIncludeInEncryptionContext";
  static final String DO_NOTHING_KEY = "DynamoDbEncryption:DoNothing";

  private final String metadataKey;

  EncryptionTag(String metadataKey) {
    this.metadataKey = metadataKey;
  }

  @Override
  public Consumer<StaticTableMetadata.Builder> modifyMetadata(
    String attributeName,
    AttributeValueType attributeValueType
  ) {
    return metadata ->
      metadata.addCustomMetadataObject(metadataKey, Collections.singleton(attributeName));
  }
}
