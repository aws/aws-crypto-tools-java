// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.Collections;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyId;

class BeaconKeyIdsTest {

  // FilterExpr.dfy GetBeaconKeyId: with no attribute values the request names no tenant, even
  // when its expressions hold value tokens, so no value is looked up.
  @Test
  void aRequestWithNoValuesNamesNoTenant() {
    assertInstanceOf(
        MaybeKeyId.ShouldHave.class,
        BeaconKeyIds.forQuery(
            BeaconVersion.of(Collections.emptyList()),
            "tenant",
            "tenant = :t",
            "secret = :s",
            null,
            null));
  }
}
