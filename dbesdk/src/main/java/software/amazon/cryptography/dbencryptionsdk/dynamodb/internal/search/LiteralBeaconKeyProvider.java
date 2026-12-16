// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A beacon key source whose keys are configured directly, with no key store (Dafny
 * {@code LiteralLoc}). A query key id must not be supplied with a literal source.
 */
public final class LiteralBeaconKeyProvider extends BeaconKeyProvider {

  private final Map<String, byte[]> keys;

  public LiteralBeaconKeyProvider(Map<String, byte[]> keys) {
    this.keys = ImmutableCopies.map(keys);
  }

  @Override
  public MaybeKeyMap getKeyMap(MaybeKeyId keyId) {
    if (!(keyId instanceof MaybeKeyId.DontUse)) {
      throw InternalException
        .builder()
        .message("Key ID should not be supplied with a literal key store.")
        .build();
    }
    return new MaybeKeyMap.Keys(keys);
  }
}
