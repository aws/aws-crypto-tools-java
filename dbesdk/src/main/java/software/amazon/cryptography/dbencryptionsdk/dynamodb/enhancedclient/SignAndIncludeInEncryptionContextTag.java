// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

/**
 * The {@link software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTag} for a
 * {@code StaticTableSchema} attribute that is signAndIncludeInEncryptionContext, the counterpart of
 * {@link DynamoDbEncryptionSignAndIncludeInEncryptionContext} on a bean.
 */
public final class SignAndIncludeInEncryptionContextTag extends EncryptionTag {

  public SignAndIncludeInEncryptionContextTag() {
    super(SIGN_AND_INCLUDE_KEY);
  }
}
