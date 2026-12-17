// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestStrings;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;

class ExpressionTokenizerTest {

  private static List<String> texts(String expression) {
    return ExpressionTokenizer.parse(expression).stream()
        .map(Token::text)
        .collect(Collectors.toList());
  }

  @Test
  void classifiesAttributesValuesAndOperators() {
    List<Token> tokens = ExpressionTokenizer.parse("#a = :v AND b < :w");

    assertEquals(
        Arrays.asList("#a", "=", ":v", "AND", "b", "<", ":w"),
        tokens.stream().map(Token::text).collect(Collectors.toList()));
    assertInstanceOf(Token.Attribute.class, tokens.get(0));
    assertEquals(Token.Symbol.EQ, tokens.get(1));
    assertInstanceOf(Token.Value.class, tokens.get(2));
    assertEquals(Token.Symbol.AND, tokens.get(3));
    assertEquals(Token.Symbol.LT, tokens.get(5));
  }

  // An attribute that is not a parseable path (a non-numeric list index) is located as one map key
  // (FilterExpr.dfy MakeAttr), not rejected.
  @Test
  void anAttributeThatIsNotAPathIsOneMapKey() {
    Token attribute = ExpressionTokenizer.parse("a[x] = :v").get(0);

    assertEquals(new Token.Attribute("a[x]", TerminalLocation.ofKey("a[x]")), attribute);
  }

  @Test
  void aLongRunOfSpacesBeforeATokenIsSkipped() {
    assertEquals(
        Arrays.asList("a", "=", ":v"),
        ExpressionTokenizer.parse(TestStrings.repeat(" ", 100_000) + "a = :v").stream()
            .map(Token::text)
            .collect(Collectors.toList()));
  }

  @Test
  void lexesTwoCharComparators() {
    assertEquals(Arrays.asList("x", "<=", "y", ">=", "z", "<>", "w"), texts("x <= y >= z <> w"));
  }

  @Test
  void keywordMatchingHasNoWordBoundary() {
    // "info" lexes as IN then the attribute "fo" — the deliberate Dafny PrefixLower quirk.
    List<Token> tokens = ExpressionTokenizer.parse("info");
    assertEquals(Token.Symbol.IN, tokens.get(0));
    assertEquals("fo", tokens.get(1).text());
    assertInstanceOf(Token.Attribute.class, tokens.get(1));
  }

  @Test
  void lexesSpecialFunctionsAndPunctuation() {
    List<Token> tokens = ExpressionTokenizer.parse("attribute_exists(#a)");
    assertEquals(Token.Symbol.ATTRIBUTE_EXISTS, tokens.get(0));
    assertEquals(Token.Symbol.OPEN, tokens.get(1));
    assertInstanceOf(Token.Attribute.class, tokens.get(2));
    assertEquals(Token.Symbol.CLOSE, tokens.get(3));
  }

  @Test
  void toExpressionRejoinsOnSingleSpaces() {
    assertEquals("#a = :v", ExpressionTokenizer.toExpression(ExpressionTokenizer.parse("#a=:v")));
  }
}
