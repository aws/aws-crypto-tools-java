// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.BeanTableSchemaAttributeTag;

/**
 * Marks a bean attribute's getter: the attribute is signAndIncludeInEncryptionContext ({@code
 * SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT}). See {@link EnhancedClientSchemas}.
 */
@Target({ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@BeanTableSchemaAttributeTag(EncryptionAttributeTags.class)
public @interface DynamoDbEncryptionSignAndIncludeInEncryptionContext {}
