// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

import software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTag;

/**
 * Maps the encryption annotations to their tags. The enhanced client's bean schema finds these
 * static methods by reflection, through {@code @BeanTableSchemaAttributeTag}, so they are public.
 */
public final class EncryptionAttributeTags {

  private EncryptionAttributeTags() {}

  public static StaticAttributeTag attributeTagFor(DynamoDbEncryptionSignOnly annotation) {
    return new SignOnlyTag();
  }

  public static StaticAttributeTag attributeTagFor(
    DynamoDbEncryptionSignAndIncludeInEncryptionContext annotation
  ) {
    return new SignAndIncludeInEncryptionContextTag();
  }

  public static StaticAttributeTag attributeTagFor(DynamoDbEncryptionDoNothing annotation) {
    return new DoNothingTag();
  }
}
