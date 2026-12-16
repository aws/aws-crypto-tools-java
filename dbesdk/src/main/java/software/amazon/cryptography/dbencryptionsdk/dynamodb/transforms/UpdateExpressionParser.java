// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Extracts the root attribute names referenced in a DynamoDB update expression,
 * resolving {@code #name} placeholders. A faithful port of the Dafny
 * {@code DynamoDbUpdateExpr.ExtractAttributes} path.
 *
 * <p>Each found name is chopped to its root attribute (before the first
 * {@code .} or {@code [}); the SET / REMOVE / ADD / DELETE clause keywords and
 * the {@code list_append} / {@code if_not_exists} functions are ignored.
 */
final class UpdateExpressionParser {

  private static final Set<String> IGNORED = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
    "SET",
    "REMOVE",
    "ADD",
    "DELETE",
    "list_append",
    "if_not_exists"
  )));

  private UpdateExpressionParser() {}

  static List<String> extractAttributes(
    String expression,
    Map<String, String> names
  ) {
    List<String> raw = extractAttributes(expression);
    if (names == null) {
      return raw;
    }
    List<String> resolved = new ArrayList<>(raw.size());
    for (String name : raw) {
      resolved.add(names.getOrDefault(name, name));
    }
    return resolved;
  }

  private static List<String> extractAttributes(String s) {
    List<String> out = new ArrayList<>();
    int position = 0;
    while (position < s.length()) {
      Token token = findToken(s, position);
      if (token.length == 0) {
        break;
      }
      if (token.name != null && !IGNORED.contains(token.name)) {
        out.add(chop(token.name));
      }
      position += token.length;
    }
    return out;
  }

  private static final class Token {

    final int length;
    final String name; // null when the token is not an attribute candidate

    Token(int length, String name) {
      this.length = length;
      this.name = name;
    }
  }

  private static Token findToken(String s, int position) {
    char character = s.charAt(position);
    if (character == '#') {
      int x = attributeLength(s, position + 1) + 1;
      return new Token(x, s.substring(position, position + x));
    }
    if (badStart(character)) {
      int x = attributeLength(s, position + 1) + 1;
      return new Token(x, null);
    }
    if (attributeStart(character)) {
      int x = attributeLength(s, position + 1) + 1;
      return new Token(x, s.substring(position, position + x));
    }
    return new Token(1, null);
  }

  // Root attribute: the part before the first '.' or '['.
  private static String chop(String s) {
    return chopOne(chopOne(s, '.'), '[');
  }

  private static String chopOne(String s, char character) {
    int index = s.indexOf(character);
    return index < 0 ? s : s.substring(0, index);
  }

  private static boolean badStart(char character) {
    return character == ':' || (character >= '0' && character <= '9');
  }

  private static boolean attributeStart(char character) {
    return (
      (character >= 'a' && character <= 'z') ||
      (character >= 'A' && character <= 'Z') ||
      character == '#' ||
      character == '_'
    );
  }

  private static boolean attributeCharacter(char character) {
    return (
      attributeStart(character) ||
      (character >= '0' && character <= '9') ||
      character == '[' ||
      character == ']' ||
      character == '.'
    );
  }

  private static int attributeLength(String s, int position) {
    int length = 0;
    while (position + length < s.length() && attributeCharacter(s.charAt(position + length))) {
      length++;
    }
    return length;
  }
}
