// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;

/**
 * The source of beacon HMAC keys for a beacon version (Dafny {@code KeySource.getKeyMap}). Either
 * keys configured directly ({@link LiteralBeaconKeyProvider}) or keys retrieved from a key store
 * and cached ({@link KeyStoreBeaconKeyProvider}).
 */
public abstract class BeaconKeyProvider {
  // Package-private: the subtypes in this package are the only ones.
  BeaconKeyProvider() {}

  /**
   * Resolve the beacon HMAC keys for a query/item, given whether a key id is available.
   *
   * @throws InternalException if a key id is supplied where none is allowed, or is required but
   *     absent; the query rewrite never asks for either
   * @throws InvalidConfigurationException if the configured key id has no UTF-8 form
   * @throws UnsupportedRequestException if the requested key id has no UTF-8 form
   */
  public abstract MaybeKeyMap getKeyMap(MaybeKeyId keyId);
}
