package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconException;

/**
 * The source of beacon HMAC keys for a beacon version (Dafny {@code KeySource.getKeyMap}).
 * Either keys configured directly ({@link LiteralBeaconKeyProvider}) or keys retrieved from a
 * key store and cached ({@link KeyStoreBeaconKeyProvider}).
 */
public sealed interface BeaconKeyProvider
  permits LiteralBeaconKeyProvider, KeyStoreBeaconKeyProvider {
  /**
   * Resolve the beacon HMAC keys for a query/item, given whether a key id is available.
   *
   * @throws BeaconException if a key id is supplied where none is allowed (or is required
   *     but absent)
   */
  MaybeKeyMap getKeyMap(MaybeKeyId keyId);
}
