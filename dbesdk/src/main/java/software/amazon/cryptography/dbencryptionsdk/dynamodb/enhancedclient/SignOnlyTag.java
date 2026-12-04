// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

/**
 * The {@link software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTag} for a
 * {@code StaticTableSchema} attribute that is signOnly, the counterpart of
 * {@link DynamoDbEncryptionSignOnly} on a bean.
 */
public final class SignOnlyTag extends EncryptionTag {

  public SignOnlyTag() {
    super(SIGN_ONLY_KEY);
  }
}
