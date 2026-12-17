// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;

class ExpressionEvaluatorTest {

  private static boolean evaluate(
      String expression,
      Map<String, AttributeValue> item,
      Map<String, String> names,
      Map<String, AttributeValue> values) {
    List<Token> rpn =
        ExpressionEvaluator.convertToRpn(
            ExpressionEvaluator.convertToPrefix(ExpressionTokenizer.parse(expression)));
    return ExpressionEvaluator.evaluateExpression(rpn, item, names, values);
  }

  @Test
  void convertToPrefixRewritesInToPrefixForm() {
    List<Token> prefix =
        ExpressionEvaluator.convertToPrefix(ExpressionTokenizer.parse("a IN (:x, :y)"));
    assertEquals(
        Arrays.asList("IN", "(", "a", ",", ":x", ",", ":y", ")"),
        prefix.stream().map(Token::text).collect(Collectors.toList()));
  }

  @Test
  void convertToPrefixRewritesBetweenToPrefixForm() {
    List<Token> prefix =
        ExpressionEvaluator.convertToPrefix(ExpressionTokenizer.parse("a BETWEEN :lo AND :hi"));
    assertEquals(
        Arrays.asList("BETWEEN", "(", "a", ",", ":lo", ",", ":hi", ")"),
        prefix.stream().map(Token::text).collect(Collectors.toList()));
  }

  @Test
  void convertToRpnOrdersOperandsBeforeOperators() {
    List<Token> rpn =
        ExpressionEvaluator.convertToRpn(ExpressionTokenizer.parse("a = :x AND b = :y"));
    assertEquals(
        Arrays.asList("a", ":x", "=", "b", ":y", "=", "AND"),
        rpn.stream().map(Token::text).collect(Collectors.toList()));
  }

  @Test
  void equalityMatchesAndMismatches() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromS("red"));
    assertTrue(
        evaluate(
            "a = :x", item, null, Collections.singletonMap(":x", AttributeValue.fromS("red"))));
    assertFalse(
        evaluate(
            "a = :x", item, null, Collections.singletonMap(":x", AttributeValue.fromS("blue"))));
  }

  @Test
  void numericComparisonIsNumericNotLexical() {
    // "10" > "9" numerically; a lexical compare would make "10" < "9" (since '1' < '9').
    Map<String, AttributeValue> item = Collections.singletonMap("n", AttributeValue.fromN("10"));
    assertTrue(
        evaluate("n > :v", item, null, Collections.singletonMap(":v", AttributeValue.fromN("9"))));
    assertFalse(
        evaluate("n < :v", item, null, Collections.singletonMap(":v", AttributeValue.fromN("9"))));
  }

  @Test
  void andRequiresBothOrRequiresEither() {
    Map<String, AttributeValue> item =
        TestMaps.mapOf("a", AttributeValue.fromS("x"), "b", AttributeValue.fromS("y"));
    Map<String, AttributeValue> values =
        TestMaps.mapOf(":x", AttributeValue.fromS("x"), ":z", AttributeValue.fromS("z"));
    assertFalse(evaluate("a = :x AND b = :z", item, null, values));
    assertTrue(evaluate("a = :x OR b = :z", item, null, values));
  }

  @Test
  void beginsWithMatchesPrefix() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromS("hello"));
    assertTrue(
        evaluate(
            "begins_with(a, :p)",
            item,
            null,
            Collections.singletonMap(":p", AttributeValue.fromS("he"))));
    assertFalse(
        evaluate(
            "begins_with(a, :p)",
            item,
            null,
            Collections.singletonMap(":p", AttributeValue.fromS("xy"))));
  }

  @Test
  void betweenIsNumericInclusive() {
    Map<String, AttributeValue> item = Collections.singletonMap("n", AttributeValue.fromN("5"));
    Map<String, AttributeValue> values =
        TestMaps.mapOf(":lo", AttributeValue.fromN("5"), ":hi", AttributeValue.fromN("10"));
    assertTrue(evaluate("n BETWEEN :lo AND :hi", item, null, values));
    assertFalse(
        evaluate(
            "n BETWEEN :lo AND :hi",
            Collections.singletonMap("n", AttributeValue.fromN("11")),
            null,
            values));
  }

  @Test
  void inMatchesMembership() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromS("g"));
    Map<String, AttributeValue> values =
        TestMaps.mapOf(":x", AttributeValue.fromS("f"), ":y", AttributeValue.fromS("g"));
    assertTrue(evaluate("a IN (:x, :y)", item, null, values));
    assertFalse(
        evaluate(
            "a IN (:x, :y)",
            Collections.singletonMap("a", AttributeValue.fromS("z")),
            null,
            values));
  }

  @Test
  void attributeExistsAndNotExistsReflectPresence() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromS("x"));
    assertTrue(evaluate("attribute_exists(a)", item, null, Collections.emptyMap()));
    assertFalse(evaluate("attribute_exists(b)", item, null, Collections.emptyMap()));
    assertTrue(evaluate("attribute_not_exists(b)", item, null, Collections.emptyMap()));
    assertFalse(evaluate("attribute_not_exists(a)", item, null, Collections.emptyMap()));
  }

  @Test
  void indirectNameResolvesThroughNamesMap() {
    Map<String, AttributeValue> item =
        Collections.singletonMap("realField", AttributeValue.fromS("v"));
    assertTrue(
        evaluate(
            "#n = :x",
            item,
            Collections.singletonMap("#n", "realField"),
            Collections.singletonMap(":x", AttributeValue.fromS("v"))));
  }

  // A filter's nested #name resolves through the names map inside the path (FilterExpr.dfy
  // StackValueFromAttr passes the names to TermLoc.dfy TermToAttr).
  @Test
  void nestedIndirectNameResolvesThroughNamesMap() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("v"))));
    assertTrue(
        evaluate(
            "a.#b = :x",
            item,
            Collections.singletonMap("#b", "b"),
            Collections.singletonMap(":x", AttributeValue.fromS("v"))));
  }

  @Test
  void groupingParensDoNotOverridePrecedence() {
    // Faithful Dafny quirk: open parens are not stacked and a close pops a single
    // operator, so "(a = :x OR b = :y) AND c = :z" evaluates as
    // "a = :x OR (b = :y AND c = :z)" (AND binds tighter than OR). With a true, b and c
    // false, standard grouping ((a OR b) AND c) is false; the Dafny grouping is true.
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "a",
            AttributeValue.fromS("x"),
            "b",
            AttributeValue.fromS("B"),
            "c",
            AttributeValue.fromS("C"));
    Map<String, AttributeValue> values =
        TestMaps.mapOf(
            ":x",
            AttributeValue.fromS("x"),
            ":y",
            AttributeValue.fromS("y"),
            ":z",
            AttributeValue.fromS("z"));
    assertTrue(evaluate("(a = :x OR b = :y) AND c = :z", item, null, values));
  }

  @Test
  void anInvalidNumberInTheFilterValuesIsAnUnsupportedRequest() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromN("1"));
    assertTrue(
        evaluate("a < :v", item, null, Collections.singletonMap(":v", AttributeValue.fromN("2"))));
    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () ->
                evaluate(
                    "a < :v",
                    item,
                    null,
                    Collections.singletonMap(":v", AttributeValue.fromN("1x"))));
    assertEquals("Invalid character in number.", thrown.getMessage());
    assertInstanceOf(InvalidItemException.class, thrown.getCause());
  }

  @Test
  void aMalformedExpressionIsAnUnsupportedRequest() {
    // A dangling operator leaves the stack malformed.
    assertThrows(
        UnsupportedRequestException.class,
        () ->
            evaluate(
                "a = ",
                Collections.singletonMap("a", AttributeValue.fromS("x")),
                null,
                Collections.emptyMap()));
  }
}
