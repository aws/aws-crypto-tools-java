// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.Beacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyDerivation;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.CompoundBeaconAssembler;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyMap;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.TerminalLocation;

class QueryBeaconizerTest {

  private static final byte[] BASE_KEY = {1, 2, 3, 4, 5};

  private static MaybeKeyMap keysFor(BeaconVersion version) {
    return new MaybeKeyMap.Keys(
        BeaconKeyDerivation.deriveHmacKeys(BASE_KEY, version.beaconNames()));
  }

  @Test
  void equalityRewritesAttributeToBeaconNameAndBeaconizesValue() {
    StandardBeaconHasher foo = StandardBeaconHasher.create("foo", 24, "foo", false, 0);
    BeaconVersion version = BeaconVersion.of(Collections.singletonList(foo));
    MaybeKeyMap keys = keysFor(version);
    ExpressionContext in =
        new ExpressionContext(
            "foo = :v", null, Collections.singletonMap(":v", AttributeValue.fromS("hello")), null);

    ExpressionContext out = QueryBeaconizer.beaconize(version, in, keys, 0);

    assertEquals("aws_dbe_b_foo = :v", out.keyExpression());
    AttributeValue expected =
        foo.getBeaconValue(
            AttributeValue.fromS("hello"), ((MaybeKeyMap.Keys) keys).keys().get("foo"), false, 0);
    assertEquals(expected, out.values().get(":v"));
  }

  @Test
  void attributeExistsDoesNotBeaconizeItsOperand() {
    BeaconVersion version =
        BeaconVersion.of(
            Collections.singletonList(StandardBeaconHasher.create("foo", 24, "foo", false, 0)));
    ExpressionContext in = new ExpressionContext("attribute_exists(foo)", null, null, null);

    ExpressionContext out = QueryBeaconizer.beaconize(version, in, keysFor(version), 0);

    assertEquals("attribute_exists ( foo )", out.keyExpression());
  }

  @Test
  void nonBeaconAttributePassesThroughUnchanged() {
    BeaconVersion version =
        BeaconVersion.of(
            Collections.singletonList(StandardBeaconHasher.create("foo", 24, "foo", false, 0)));
    ExpressionContext in =
        new ExpressionContext(
            "plain = :v", null, Collections.singletonMap(":v", AttributeValue.fromS("x")), null);

    ExpressionContext out = QueryBeaconizer.beaconize(version, in, keysFor(version), 0);

    assertEquals("plain = :v", out.keyExpression());
    assertEquals(AttributeValue.fromS("x"), out.values().get(":v"));
  }

  @Test
  void indirectNameIsRemappedToBeaconNameInNamesMap() {
    StandardBeaconHasher foo = StandardBeaconHasher.create("foo", 24, "foo", false, 0);
    BeaconVersion version = BeaconVersion.of(Collections.singletonList(foo));
    MaybeKeyMap keys = keysFor(version);
    ExpressionContext in =
        new ExpressionContext(
            "#a = :v",
            null,
            Collections.singletonMap(":v", AttributeValue.fromS("hello")),
            Collections.singletonMap("#a", "foo"));

    ExpressionContext out = QueryBeaconizer.beaconize(version, in, keys, 0);

    assertEquals("#a = :v", out.keyExpression());
    assertEquals("aws_dbe_b_foo", out.names().get("#a"));
    AttributeValue expected =
        foo.getBeaconValue(
            AttributeValue.fromS("hello"), ((MaybeKeyMap.Keys) keys).keys().get("foo"), false, 0);
    assertEquals(expected, out.values().get(":v"));
  }

  @Test
  void sizeOnBeaconIsRejected() {
    BeaconVersion version =
        BeaconVersion.of(
            Collections.singletonList(StandardBeaconHasher.create("foo", 24, "foo", false, 0)));
    ExpressionContext in =
        new ExpressionContext(
            "size(foo) > :v",
            null,
            Collections.singletonMap(":v", AttributeValue.fromN("5")),
            null);

    UnsupportedRequestException ex =
        assertThrows(
            UnsupportedRequestException.class,
            () -> QueryBeaconizer.beaconize(version, in, keysFor(version), 0));
    assertTrue(ex.getMessage().contains("size"));
  }

  @Test
  void standardBeaconRejectsInequality() {
    BeaconVersion version =
        BeaconVersion.of(
            Collections.singletonList(StandardBeaconHasher.create("foo", 24, "foo", false, 0)));
    ExpressionContext in =
        new ExpressionContext(
            "foo < :v", null, Collections.singletonMap(":v", AttributeValue.fromN("5")), null);

    UnsupportedRequestException ex =
        assertThrows(
            UnsupportedRequestException.class,
            () -> QueryBeaconizer.beaconize(version, in, keysFor(version), 0));
    assertTrue(ex.getMessage().contains("standard beacon"));
  }

  @Test
  void valueUsedInTwoBeaconContextsIsRejected() {
    // foo and bar hash under distinct keys, so the same value yields two different
    // beacon values for :v, which the single-value-one-context rule forbids.
    BeaconVersion version =
        BeaconVersion.of(
            Arrays.asList(
                StandardBeaconHasher.create("foo", 24, "foo", false, 0),
                StandardBeaconHasher.create("bar", 24, "bar", false, 0)));
    ExpressionContext in =
        new ExpressionContext(
            "foo = :v OR bar = :v",
            null,
            Collections.singletonMap(":v", AttributeValue.fromS("x")),
            null);

    UnsupportedRequestException ex =
        assertThrows(
            UnsupportedRequestException.class,
            () -> QueryBeaconizer.beaconize(version, in, keysFor(version), 0));
    assertTrue(ex.getMessage().contains("two different contexts"));
  }

  @Test
  void queryingAnEncryptedNonBeaconFieldIsRejected() {
    BeaconVersion version =
        BeaconVersion.create(
            Collections.singletonList(
                new Beacon.Standard(StandardBeaconHasher.create("foo", 24, "foo", false, 0))),
            Collections.emptyMap(),
            Collections.singleton("secret"));
    ExpressionContext in =
        new ExpressionContext(
            "secret = :v", null, Collections.singletonMap(":v", AttributeValue.fromS("x")), null);

    UnsupportedRequestException ex =
        assertThrows(
            UnsupportedRequestException.class,
            () -> QueryBeaconizer.beaconize(version, in, keysFor(version), 0));
    assertTrue(ex.getMessage().contains("secret"));
  }

  @Test
  void compoundEqualityRewriteMatchesDirectBeaconValue() {
    // A compound beacon query is rewritten to aws_dbe_b_<name> and its value beaconized;
    // the result must equal CompoundBeaconAssembler.getBeaconValue for the same value, which is
    // what the stored write-path beacon equals (the equality-match property).
    StandardBeaconHasher encBeacon =
        StandardBeaconHasher.create("enc", 24, "e", false, 0, null, true);
    CompoundBeaconAssembler comp =
        CompoundBeaconAssembler.create(
            "comp",
            '.',
            Arrays.asList(
                new BeaconPart.Signed("S_", "sig", TerminalLocation.make("s")),
                new BeaconPart.Encrypted("E_", encBeacon)),
            Collections.emptyList());
    BeaconVersion version =
        BeaconVersion.create(
            Arrays.asList(new Beacon.Standard(encBeacon), new Beacon.Compound(comp)),
            Collections.emptyMap());
    MaybeKeyMap keys = keysFor(version);
    ExpressionContext in =
        new ExpressionContext(
            "comp = :c",
            null,
            Collections.singletonMap(":c", AttributeValue.fromS("S_foo.E_bar")),
            null);

    ExpressionContext out = QueryBeaconizer.beaconize(version, in, keys, 0);

    assertEquals("aws_dbe_b_comp = :c", out.keyExpression());
    AttributeValue expected =
        comp.getBeaconValue(AttributeValue.fromS("S_foo.E_bar"), keys, true, 0);
    assertEquals(expected, out.values().get(":c"));
  }
}
