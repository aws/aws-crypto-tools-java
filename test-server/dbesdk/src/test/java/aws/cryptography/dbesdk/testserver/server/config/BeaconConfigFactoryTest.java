// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import aws.cryptography.dbesdk.testserver.server.model.BeaconKeySource;
import aws.cryptography.dbesdk.testserver.server.model.BeaconKeyStore;
import aws.cryptography.dbesdk.testserver.server.model.BeaconStyle;
import aws.cryptography.dbesdk.testserver.server.model.BeaconVersion;
import aws.cryptography.dbesdk.testserver.server.model.CompoundBeacon;
import aws.cryptography.dbesdk.testserver.server.model.Constructor;
import aws.cryptography.dbesdk.testserver.server.model.ConstructorPart;
import aws.cryptography.dbesdk.testserver.server.model.EncryptedPart;
import aws.cryptography.dbesdk.testserver.server.model.SearchConfig;
import aws.cryptography.dbesdk.testserver.server.model.Shared;
import aws.cryptography.dbesdk.testserver.server.model.SharedSet;
import aws.cryptography.dbesdk.testserver.server.model.SignedPart;
import aws.cryptography.dbesdk.testserver.server.model.SingleKeyStore;
import aws.cryptography.dbesdk.testserver.server.model.StandardBeacon;
import java.util.List;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

class BeaconConfigFactoryTest {

  private static BeaconVersion.Builder version() {
    return BeaconVersion
      .builder()
      .version(1)
      .keyStore(
        BeaconKeyStore
          .builder()
          .ddbTableName("keys")
          .logicalKeyStoreName("keys")
          .kmsKeyArn("arn:aws:kms:us-west-2:111122223333:key/k")
          .build()
      )
      .keySource(
        BeaconKeySource.builder().single(SingleKeyStore.builder().keyId("id").cacheTtlSeconds(60).build()).build()
      )
      .standardBeacons(List.of(StandardBeacon.builder().name("secret").length(16).build()));
  }

  private static SearchConfig search(BeaconVersion version) {
    return SearchConfig.builder().versions(List.of(version)).writeVersion(1).build();
  }

  // The model names an encrypted part's beacon and a constructor's parts; the public types take
  // the configured beacon and part objects.
  @Test
  void namedPartsBecomeTheConfiguredObjects() {
    BeaconVersion version = version()
      .encryptedParts(List.of(EncryptedPart.builder().name("secret").prefix("S-").build()))
      .signedParts(List.of(SignedPart.builder().name("signed").prefix("G-").build()))
      .compoundBeacons(
        List.of(
          CompoundBeacon
            .builder()
            .name("c")
            .split(".")
            .constructors(
              List.of(
                Constructor
                  .builder()
                  .parts(
                    List.of(
                      ConstructorPart.builder().name("secret").required(false).build(),
                      ConstructorPart.builder().name("signed").required(true).build()
                    )
                  )
                  .build()
              )
            )
            .build()
        )
      )
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    assertSame(config.standardBeacons().get(0), config.encryptedParts().get(0).beacon());
    var part = config.compoundBeacons().get(0).constructors().get(0).parts().get(0);
    assertSame(config.encryptedParts().get(0), part.encryptedPart().orElseThrow());
    assertEquals(false, part.isRequired());
    var signed = config.compoundBeacons().get(0).constructors().get(0).parts().get(1);
    assertSame(config.signedParts().get(0), signed.signedPart().orElseThrow());
  }

  // A shared style takes the listed beacon object, even one listed after it, so the library's
  // object check passes.
  @Test
  void aSharedStyleTakesTheListedBeacon() {
    BeaconVersion version = version()
      .standardBeacons(
        List.of(
          StandardBeacon.builder().name("a").length(16).style(shared("b")).build(),
          StandardBeacon.builder().name("b").length(16).build(),
          StandardBeacon.builder().name("c").length(16).style(sharedSet("b")).build()
        )
      )
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    List<software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon> beacons = config.standardBeacons();
    assertSame(beacons.get(1), beacons.get(0).style().orElseThrow().sharedWith().orElseThrow());
    assertSame(beacons.get(1), beacons.get(2).style().orElseThrow().sharedWith().orElseThrow());
  }

  // A beacon shared with a shared beacon is the library's share-chain rejection, not an object match.
  @Test
  void aShareChainIsRejected() {
    BeaconVersion version = version()
      .standardBeacons(
        List.of(
          StandardBeacon.builder().name("a").length(16).style(shared("b")).build(),
          StandardBeacon.builder().name("b").length(16).style(sharedSet("c")).build(),
          StandardBeacon.builder().name("c").length(16).build()
        )
      )
      .build();

    assertEquals(
      "Beacon a is shared with b, but b is itself shared with c. A beacon can only share with a beacon that is not " +
      "shared.",
      assertThrowsExactly(InvalidConfigurationException.class, () -> BeaconConfigFactory.create(search(version))).getMessage()
    );
  }

  // A beacon shared to itself can't hold itself, so it gets a stand-in of its name: create ends, with
  // no endless recursion, in the library's "shared with itself" rejection, not an object match.
  @Test
  void aBeaconSharedToItselfIsRejectedWithoutRecursing() {
    BeaconVersion version = version()
      .standardBeacons(List.of(StandardBeacon.builder().name("a").length(16).style(shared("a")).build()))
      .build();

    assertEquals(
      "Beacon a is shared with itself. A beacon can only share with another beacon that is not shared.",
      assertThrowsExactly(InvalidConfigurationException.class, () -> BeaconConfigFactory.create(search(version))).getMessage()
    );
  }

  @Test
  void aBeaconSharedToAnUnlistedNameGetsAStandIn() {
    BeaconVersion version = version()
      .standardBeacons(List.of(StandardBeacon.builder().name("a").length(16).style(shared("nope")).build()))
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    assertEquals("nope", config.standardBeacons().get(0).style().orElseThrow().sharedWith().orElseThrow().name());
  }

  // In a share cycle the back edge gets a stand-in; the library reports the share itself.
  @Test
  void aShareCycleIsRejected() {
    BeaconVersion version = version()
      .standardBeacons(
        List.of(
          StandardBeacon.builder().name("a").length(16).style(shared("b")).build(),
          StandardBeacon.builder().name("b").length(16).style(shared("a")).build()
        )
      )
      .build();

    assertEquals(
      "Beacon a is shared with b, but b is itself shared with a. A beacon can only share with a beacon that is not " +
      "shared.",
      assertThrowsExactly(InvalidConfigurationException.class, () -> BeaconConfigFactory.create(search(version))).getMessage()
    );
  }

  private static BeaconStyle shared(String other) {
    return BeaconStyle.builder().shared(Shared.builder().other(other).build()).build();
  }

  private static BeaconStyle sharedSet(String other) {
    return BeaconStyle.builder().sharedSet(SharedSet.builder().other(other).build()).build();
  }

  @Test
  void partitionSettingsReachTheConfiguration() {
    SearchConfig search = search(
      version()
        .standardBeacons(List.of(StandardBeacon.builder().name("secret").length(16).numberOfPartitions(3).build()))
        .maximumNumberOfPartitions(5)
        .defaultNumberOfPartitions(2)
        .build()
    );

    BeaconConfig config = BeaconConfigFactory.create(search);

    assertEquals(5, config.maximumNumberOfPartitions());
    assertEquals(2, config.defaultNumberOfPartitions());
    assertEquals(3, config.standardBeacons().get(0).numberOfPartitions().getAsInt());
  }

  @Test
  void aWriteVersionOtherThanOneIsRejected() {
    SearchConfig search = SearchConfig.builder().versions(List.of(version().build())).writeVersion(2).build();

    IllegalArgumentException e = assertThrowsExactly(
      IllegalArgumentException.class,
      () -> BeaconConfigFactory.create(search)
    );
    assertEquals("writeVersion must be '1'.", e.getMessage());
  }
}
