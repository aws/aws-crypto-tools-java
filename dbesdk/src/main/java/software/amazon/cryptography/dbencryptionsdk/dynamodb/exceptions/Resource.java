// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import java.io.Serializable;

/**
 * What a failure is about, such as a KMS key or a key store table; see {@link
 * DynamoDbEncryptionException#resource()}. Test it with {@code instanceof}.
 */
public abstract class Resource implements Serializable {
  // Package-private: the subtypes in this package are the only ones.
  Resource() {}
}
