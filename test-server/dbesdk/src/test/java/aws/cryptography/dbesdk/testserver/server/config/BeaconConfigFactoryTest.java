package aws.cryptography.dbesdk.testserver.server.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

  // A shared style takes the listed beacon object, even one listed after it or itself shared, so
  // the library's object check passes and its own share checks decide.
  @Test
  void aSharedStyleTakesTheListedBeacon() {
    BeaconVersion version = version()
      .standardBeacons(
        List.of(
          StandardBeacon.builder().name("a").length(16).style(shared("b")).build(),
          StandardBeacon.builder().name("b").length(16).style(sharedSet("c")).build(),
          StandardBeacon.builder().name("c").length(16).build()
        )
      )
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    List<software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon> beacons = config.standardBeacons();
    assertSame(beacons.get(1), beacons.get(0).style().orElseThrow().sharedWith().orElseThrow());
    assertSame(beacons.get(2), beacons.get(1).style().orElseThrow().sharedWith().orElseThrow());
  }

  // A beacon shared to itself can't hold itself, so it gets a stand-in of its name, which the
  // library leaves to its "shared to itself" check: create returns, with no endless recursion and
  // no object-match rejection.
  @Test
  void aBeaconSharedToItselfGetsAStandIn() {
    BeaconVersion version = version()
      .standardBeacons(List.of(StandardBeacon.builder().name("a").length(16).style(shared("a")).build()))
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    var sharedWith = config.standardBeacons().get(0).style().orElseThrow().sharedWith().orElseThrow();
    assertEquals("a", sharedWith.name());
  }

  @Test
  void aBeaconSharedToAnUnlistedNameGetsAStandIn() {
    BeaconVersion version = version()
      .standardBeacons(List.of(StandardBeacon.builder().name("a").length(16).style(shared("nope")).build()))
      .build();

    BeaconConfig config = BeaconConfigFactory.create(search(version));

    assertEquals("nope", config.standardBeacons().get(0).style().orElseThrow().sharedWith().orElseThrow().name());
  }

  // In a share cycle the back edge gets a stand-in, which differs from the listed beacon, so the
  // library's object check rejects the configuration.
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

    String message = assertThrowsExactly(
      InvalidConfigurationException.class,
      () -> BeaconConfigFactory.create(search(version))
    ).getMessage();
    assertTrue(message.startsWith("Standard beacon b's style is given "), message);
  }

  private static BeaconStyle shared(String other) {
    return BeaconStyle.builder().shared(Shared.builder().other(other).build()).build();
  }

  private static BeaconStyle sharedSet(String other) {
    return BeaconStyle.builder().sharedSet(SharedSet.builder().other(other).build()).build();
  }

  @Test
  void partitionSettingsAreNotServedYet() {
    SearchConfig search = search(version().maximumNumberOfPartitions(2).build());

    assertThrowsExactly(UnsupportedOperationException.class, () -> BeaconConfigFactory.create(search));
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
