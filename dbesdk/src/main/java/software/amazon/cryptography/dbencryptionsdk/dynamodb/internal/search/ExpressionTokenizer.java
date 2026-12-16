// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

/**
 * The parsed-token model and tokenizer for DynamoDB condition / key-condition expressions,
 * a faithful port of {@code DynamoDBFilterExpr}'s {@code Token} datatype and
 * {@code ParseExpr}/{@code FindIndexToken}.
 *
 * <p>Keyword matching deliberately does not require a word boundary (Dafny {@code PrefixLower}
 * does not), so a token beginning with a keyword's letters is lexed as that keyword
 * (e.g. {@code info} lexes as {@code IN} then {@code fo}). This quirk is replicated exactly
 * for behavioral parity.
 */
public final class ExpressionTokenizer {

  private ExpressionTokenizer() {}

  /**
   * One parsed token (Dafny {@code Token}): an {@link Attribute}, a {@link Value} or a {@link
   * Symbol}, and no other type.
   */
  public interface Token {
    /** The token's source text (Dafny {@code TokenToString}). */
    String text();

    /** An attribute reference: a bare name, a {@code #name} placeholder, or a document path. */
    static final class Attribute implements Token {
      private final String text;
      private final TerminalLocation location;

      public Attribute(String text, TerminalLocation location) {
        this.text = text;
        this.location = location;
      }

      public String text() {
        return text;
      }

      public TerminalLocation location() {
        return location;
      }

      @Override
      public boolean equals(Object other) {
        if (this == other) {
          return true;
        }
        if (!(other instanceof Attribute)) {
          return false;
        }
        Attribute that = (Attribute) other;
        return Objects.equals(text, that.text) && Objects.equals(location, that.location);
      }

      @Override
      public int hashCode() {
        return Objects.hash(text, location);
      }

      @Override
      public String toString() {
        return "Attribute[text=" + text + ", location=" + location + "]";
      }
    }

    /** A {@code :value} placeholder into {@code ExpressionAttributeValues}. */
    static final class Value implements Token {
      private final String text;

      public Value(String text) {
        this.text = text;
      }

      public String text() {
        return text;
      }

      @Override
      public boolean equals(Object other) {
        if (this == other) {
          return true;
        }
        if (!(other instanceof Value)) {
          return false;
        }
        Value that = (Value) other;
        return Objects.equals(text, that.text);
      }

      @Override
      public int hashCode() {
        return Objects.hash(text);
      }

      @Override
      public String toString() {
        return "Value[text=" + text + "]";
      }
    }

    /** An operator, keyword, or punctuation token. */
    enum Symbol implements Token {
      EQ("="),
      NE("<>"),
      LT("<"),
      GT(">"),
      LE("<="),
      GE(">="),
      BETWEEN("BETWEEN"),
      IN("IN"),
      OPEN("("),
      CLOSE(")"),
      COMMA(","),
      NOT("NOT"),
      AND("AND"),
      OR("OR"),
      ATTRIBUTE_EXISTS("attribute_exists"),
      ATTRIBUTE_NOT_EXISTS("attribute_not_exists"),
      ATTRIBUTE_TYPE("attribute_type"),
      BEGINS_WITH("begins_with"),
      CONTAINS("contains"),
      SIZE("size");

      private final String text;

      Symbol(String text) {
        this.text = text;
      }

      @Override
      public String text() {
        return text;
      }
    }
  }

  /** Tokenize an expression (Dafny {@code ParseExpr}); an unrecognized character ends parsing. */
  public static List<Token> parse(String expression) {
    List<Token> tokens = new ArrayList<>();
    int position = 0;
    while (position < expression.length()) {
      Lexed lexed = findIndexToken(expression, position);
      if (lexed.length <= 0) {
        break;
      }
      tokens.add(lexed.token);
      position += lexed.length;
    }
    return tokens;
  }

  /** Rebuild an expression from tokens, joined with single spaces (Dafny {@code ParsedExprToString}). */
  public static String toExpression(List<Token> tokens) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < tokens.size(); i++) {
      if (i > 0) {
        out.append(' ');
      }
      out.append(tokens.get(i).text());
    }
    return out.toString();
  }

  private static final class Lexed {
    private final int length;
    private final Token token;

    private Lexed(int length, Token token) {
      this.length = length;
      this.token = token;
    }

    public int length() {
      return length;
    }

    public Token token() {
      return token;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Lexed)) {
        return false;
      }
      Lexed that = (Lexed) other;
      return length == that.length && Objects.equals(token, that.token);
    }

    @Override
    public int hashCode() {
      return Objects.hash(length, token);
    }

    @Override
    public String toString() {
      return "Lexed[length=" + length + ", token=" + token + "]";
    }
  }

  // The next token and the characters it consumes (Dafny FindIndexToken). A zero length
  // means "stop" (end of input or an unrecognized character).
  // Leading spaces count toward the token that follows them. They are skipped in a loop, not one
  // call per space, so a long run of spaces can't overflow the stack.
  private static Lexed findIndexToken(String s, int position) {
    int n = s.length();
    int spaces = 0;
    while (position + spaces < n && s.charAt(position + spaces) == ' ') {
      spaces++;
    }
    if (spaces > 0) {
      Lexed next = position + spaces < n ? findIndexToken(s, position + spaces) : stop();
      return next.length == 0 ? next : new Lexed(next.length + spaces, next.token);
    }
    char character = s.charAt(position);
    int remaining = n - position;
    if (character == '(') {
      return new Lexed(1, Token.Symbol.OPEN);
    }
    if (character == ')') {
      return new Lexed(1, Token.Symbol.CLOSE);
    }
    if (character == ',') {
      return new Lexed(1, Token.Symbol.COMMA);
    }
    if (character == '=') {
      return new Lexed(1, Token.Symbol.EQ);
    }
    if (character == '<') {
      if (remaining == 1) {
        return new Lexed(1, Token.Symbol.LT);
      }
      char next = s.charAt(position + 1);
      if (next == '=') {
        return new Lexed(2, Token.Symbol.LE);
      }
      return next == '>'
        ? new Lexed(2, Token.Symbol.NE)
        : new Lexed(1, Token.Symbol.LT);
    }
    if (character == '>') {
      if (remaining == 1) {
        return new Lexed(1, Token.Symbol.GT);
      }
      return s.charAt(position + 1) == '='
        ? new Lexed(2, Token.Symbol.GE)
        : new Lexed(1, Token.Symbol.GT);
    }
    if (prefixLower("in", s, position)) {
      return new Lexed(2, Token.Symbol.IN);
    }
    if (prefixLower("between", s, position)) {
      return new Lexed(7, Token.Symbol.BETWEEN);
    }
    if (prefixLower("and", s, position)) {
      return new Lexed(3, Token.Symbol.AND);
    }
    if (prefixLower("or", s, position)) {
      return new Lexed(2, Token.Symbol.OR);
    }
    if (prefixLower("not", s, position)) {
      return new Lexed(3, Token.Symbol.NOT);
    }
    if (prefixLower("attribute_not_exists", s, position)) {
      return new Lexed(20, Token.Symbol.ATTRIBUTE_NOT_EXISTS);
    }
    if (prefixLower("attribute_type", s, position)) {
      return new Lexed(14, Token.Symbol.ATTRIBUTE_TYPE);
    }
    if (prefixLower("begins_with", s, position)) {
      return new Lexed(11, Token.Symbol.BEGINS_WITH);
    }
    if (prefixLower("attribute_exists", s, position)) {
      return new Lexed(16, Token.Symbol.ATTRIBUTE_EXISTS);
    }
    if (prefixLower("contains", s, position)) {
      return new Lexed(8, Token.Symbol.CONTAINS);
    }
    if (prefixLower("size", s, position)) {
      return new Lexed(4, Token.Symbol.SIZE);
    }
    if (character == ':') {
      int length = valueLength(s, position + 1) + 1;
      return new Lexed(length, new Token.Value(s.substring(position, position + length)));
    }
    if (character == '#') {
      int length = valueLength(s, position + 1) + 1;
      return new Lexed(length, makeAttribute(s.substring(position, position + length)));
    }
    int length = attributeLength(s, position);
    if (length == 0) {
      return stop();
    }
    return new Lexed(length, makeAttribute(s.substring(position, position + length)));
  }

  private static Lexed stop() {
    return new Lexed(0, Token.Symbol.CLOSE);
  }

  // An attribute token's location (Dafny MakeAttr): the parsed document path, or a single
  // map key when the text is not a parseable path (e.g. a list index that is not a number).
  private static Token makeAttribute(String s) {
    try {
      return new Token.Attribute(s, TerminalLocation.make(s));
    } catch (InvalidConfigurationException notAPath) {
      return new Token.Attribute(s, TerminalLocation.ofKey(s));
    }
  }

  // Matches the fixed, already-lowercase keyword against s[position..], lowercasing only ASCII
  // A-Z (Dafny CharLower), with no trailing word boundary.
  private static boolean prefixLower(String keyword, String s, int position) {
    if (position + keyword.length() > s.length()) {
      return false;
    }
    for (int i = 0; i < keyword.length(); i++) {
      if (keyword.charAt(i) != asciiLower(s.charAt(position + i))) {
        return false;
      }
    }
    return true;
  }

  private static char asciiLower(char character) {
    return (character >= 'A' && character <= 'Z') ? (char) (character - 'A' + 'a') : character;
  }

  public static boolean valueChar(char character) {
    return (
      (character >= 'a' && character <= 'z') ||
      (character >= 'A' && character <= 'Z') ||
      (character >= '0' && character <= '9') ||
      character == '_'
    );
  }

  private static boolean attributeChar(char character) {
    return (
      valueChar(character) ||
      character == ':' ||
      character == '[' ||
      character == ']' ||
      character == '.' ||
      character == '#'
    );
  }

  private static int valueLength(String s, int position) {
    int length = 0;
    while (position + length < s.length() && valueChar(s.charAt(position + length))) {
      length++;
    }
    return length;
  }

  private static int attributeLength(String s, int position) {
    int length = 0;
    while (position + length < s.length() && attributeChar(s.charAt(position + length))) {
      length++;
    }
    return length;
  }
}
