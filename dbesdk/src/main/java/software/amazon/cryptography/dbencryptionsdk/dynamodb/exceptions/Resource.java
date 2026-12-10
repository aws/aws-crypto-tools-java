// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.io.Serializable;

/**
 * What a failure is about, such as a KMS key or a key store table; see {@link
 * DynamoDbEncryptionException#resource()}. Test it with {@code instanceof}.
 */
public sealed interface Resource
  extends Serializable
  permits
    KmsKeyResource,
    BranchKeyResource,
    KeyStoreTableResource,
    KeyringResource,
    CustomComponentResource,
    EncryptedTableResource {}
