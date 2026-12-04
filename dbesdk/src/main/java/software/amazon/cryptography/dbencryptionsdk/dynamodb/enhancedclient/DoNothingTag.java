// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

/**
 * The {@link software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTag} for a
 * {@code StaticTableSchema} attribute that is doNothing, the counterpart of
 * {@link DynamoDbEncryptionDoNothing} on a bean.
 */
public final class DoNothingTag extends EncryptionTag {

  public DoNothingTag() {
    super(DO_NOTHING_KEY);
  }
}
