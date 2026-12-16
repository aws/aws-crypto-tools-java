// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.FloatCompare;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.NumberNormalizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;

/**
 * Evaluates a parsed condition expression against a single item (DynamoDBFilterExpr's
 * {@code ConvertToPrefix} / {@code ConvertToRpn} / {@code EvalExpr}). The output filter uses
 * it to re-check each decrypted item against the original key/filter predicate and discard
 * the false positives a beacon query's truncated-hash matching lets through.
 *
 * <p>Evaluation is three steps: {@link #convertToPrefix} rewrites {@code A IN (X,Y)} and
 * {@code A BETWEEN X AND Y} into prefix function form, {@link #convertToRpn} converts the
 * infix tokens to reverse Polish notation with a shunting-yard pass, and {@link #evaluateExpression}
 * runs the RPN on a value stack.
 *
 * <p>Faithful-parity note: the Dafny shunting-yard does not push an open paren and pops a
 * single operator per close paren, so grouping parentheses do not override operator
 * precedence (e.g. {@code (a = :x OR b = :y) AND c = :z} evaluates as
 * {@code a = :x OR (b = :y AND c = :z)}, since {@code AND} binds tighter than {@code OR}).
 * Function-call parentheses still work. This is replicated exactly for cross-language parity;
 * key-condition expressions disallow {@code OR}, so only parenthesized mixed {@code AND}/
 * {@code OR} filter expressions are affected.
 */
final class ExpressionEvaluator {

  private ExpressionEvaluator() {}

  /** The evaluation stack holds a boolean, a located value, or the "attribute absent" marker. */
  private interface StackValue {}

  private static final class BoolValue implements StackValue {
    private final boolean value;

    private BoolValue(boolean value) {
      this.value = value;
    }

    public boolean value() {
      return value;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof BoolValue)) {
        return false;
      }
      BoolValue that = (BoolValue) other;
      return value == that.value;
    }

    @Override
    public int hashCode() {
      return Objects.hash(value);
    }

    @Override
    public String toString() {
      return "BoolValue[value=" + value + "]";
    }
  }

  private static final class AttributeStackValue implements StackValue {
    private final AttributeValue value;

    private AttributeStackValue(AttributeValue value) {
      this.value = value;
    }

    public AttributeValue value() {
      return value;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof AttributeStackValue)) {
        return false;
      }
      AttributeStackValue that = (AttributeStackValue) other;
      return Objects.equals(value, that.value);
    }

    @Override
    public int hashCode() {
      return Objects.hash(value);
    }

    @Override
    public String toString() {
      return "AttributeStackValue[value=" + value + "]";
    }
  }

  private enum Absent implements StackValue {
    ABSENT,
  }

  /**
   * Rewrite {@code A IN (X, Y, ...)} to {@code IN ( A , X , Y )} and
   * {@code A BETWEEN X AND Y} to {@code BETWEEN ( A , X , Y )}, so both read as ordinary
   * prefix function calls for {@link #convertToRpn} (Dafny {@code ConvertToPrefix}).
   */
  static List<Token> convertToPrefix(List<Token> input) {
    List<Token> out = new ArrayList<>(input.size());
    int position = 0;
    int n = input.size();
    while (position < n) {
      if (n - position < 5) {
        out.addAll(input.subList(position, n));
        break;
      }
      if (isIn(input, position)) {
        out.add(input.get(position + 1)); // IN
        out.add(input.get(position + 2)); // (
        out.add(input.get(position)); // the attribute
        out.add(Token.Symbol.COMMA);
        position += 3;
        continue;
      }
      int[] between = isBetween(input, position);
      if (between != null) {
        int p1 = between[0];
        int p2 = between[1];
        int p3 = between[2];
        out.add(Token.Symbol.BETWEEN);
        out.add(Token.Symbol.OPEN);
        out.addAll(input.subList(position, position + p1)); // the attribute
        out.add(Token.Symbol.COMMA);
        out.addAll(input.subList(position + p1 + 1, position + p1 + p2 + 1)); // lower bound
        out.add(Token.Symbol.COMMA);
        out.addAll(input.subList(position + p1 + p2 + 2, position + p1 + p2 + p3 + 2)); // upper bound
        out.add(Token.Symbol.CLOSE);
        position += p1 + p2 + p3 + 2;
        continue;
      }
      out.add(input.get(position));
      position++;
    }
    return out;
  }

  // "A IN (" — a variable, then IN, then an open paren.
  private static boolean isIn(List<Token> input, int position) {
    return (
      position + 2 < input.size() &&
      isVariable(input.get(position)) &&
      input.get(position + 1) == Token.Symbol.IN &&
      input.get(position + 2) == Token.Symbol.OPEN
    );
  }

  // "VAR_OR_SIZE BETWEEN VAR_OR_SIZE AND VAR_OR_SIZE" starting at position; returns the three
  // operand token-lengths {p1, p2, p3} or null if the shape does not match (Dafny IsBetween).
  private static int[] isBetween(List<Token> input, int position) {
    int n = input.size();
    if (n < position + 5) {
      return null;
    }
    int p1 = variableOrSize(input, position);
    if (
      p1 <= 0 ||
      position + p1 + 1 >= n ||
      input.get(position + p1) != Token.Symbol.BETWEEN
    ) {
      return null;
    }
    int p2 = variableOrSize(input, position + p1 + 1);
    if (
      p2 <= 0 ||
      position + p1 + p2 + 2 >= n ||
      input.get(position + p1 + p2 + 1) != Token.Symbol.AND
    ) {
      return null;
    }
    int p3 = variableOrSize(input, position + p1 + p2 + 2);
    return p3 > 0 ? new int[] { p1, p2, p3 } : null;
  }

  // Token-length of an operand: 1 for a value/attribute, 4 for size(var), else 0 (VarOrSize).
  private static int variableOrSize(List<Token> input, int position) {
    if (position >= input.size()) {
      return 0;
    }
    if (isVariable(input.get(position))) {
      return 1;
    }
    if (
      position + 3 < input.size() &&
      input.get(position) == Token.Symbol.SIZE &&
      input.get(position + 1) == Token.Symbol.OPEN &&
      isVariable(input.get(position + 2)) &&
      input.get(position + 3) == Token.Symbol.CLOSE
    ) {
      return 4;
    }
    return 0;
  }

  /**
   * Convert infix tokens to reverse Polish notation (Dafny {@code ConvertToRpn}). Functions
   * are pushed and emitted when their arguments close; comparison and boolean operators are
   * emitted by precedence. See the class note on parenthesis handling.
   */
  static List<Token> convertToRpn(List<Token> input) {
    List<Token> out = new ArrayList<>(input.size());
    List<Token> stack = new ArrayList<>();
    int position = 0;
    int n = input.size();
    while (position < n) {
      Token t = input.get(position);
      if (t instanceof Token.Attribute || t instanceof Token.Value) {
        out.add(t);
        position++;
      } else if (isFunction(t)) {
        stack.add(t);
        position++;
      } else if (t == Token.Symbol.COMMA) {
        if (!stack.isEmpty() && !isFunction(top(stack))) {
          out.add(pop(stack));
        }
        position++;
      } else if (t == Token.Symbol.CLOSE) {
        if (!stack.isEmpty()) {
          if (top(stack) == Token.Symbol.OPEN) {
            pop(stack);
          } else {
            out.add(pop(stack));
          }
        }
        position++;
      } else if (isComparison(t) || t == Token.Symbol.AND || t == Token.Symbol.OR) {
        if (!stack.isEmpty() && precedence(top(stack)) >= precedence(t)) {
          out.add(pop(stack)); // keep popping against this same token
        } else {
          stack.add(t);
          position++;
        }
      } else {
        // Open (never stacked) and any stray token: skip.
        position++;
      }
    }
    while (!stack.isEmpty()) {
      out.add(pop(stack));
    }
    return out;
  }

  private static Token top(List<Token> stack) {
    return stack.get(stack.size() - 1);
  }

  private static Token pop(List<Token> stack) {
    return stack.remove(stack.size() - 1);
  }

  /**
   * Whether {@code item} satisfies the RPN-form predicate (Dafny {@code EvalExpr}). Values
   * resolve through {@code values}, attributes through {@code names}/the item; the single
   * remaining boolean on the stack is the result.
   *
   * @throws UnsupportedRequestException if the expression is malformed (bad stack,
   *     wrong operand types) or references a value name absent from {@code values}
   */
  static boolean evaluateExpression(
    List<Token> rpn,
    Map<String, AttributeValue> item,
    Map<String, String> names,
    Map<String, AttributeValue> values
  ) {
    List<StackValue> stack = new ArrayList<>();
    for (Token t : rpn) {
      if (t instanceof Token.Value) {
        Token.Value value = (Token.Value) t;
        stack.add(stackValueFromValue(value.text(), values));
      } else if (t instanceof Token.Attribute) {
        Token.Attribute attribute = (Token.Attribute) t;
        stack.add(stackValueFromAttribute(attribute, item, names));
      } else if (t == Token.Symbol.NOT) {
        if (stack.isEmpty()) {
          throw error("Empty stack for unary op");
        }
        stack.add(applyUnary(stack.remove(stack.size() - 1)));
      } else if (isBinary(t)) {
        if (stack.size() < 2) {
          throw error("Empty stack for binary op");
        }
        StackValue y = stack.remove(stack.size() - 1);
        StackValue x = stack.remove(stack.size() - 1);
        stack.add(applyBinary(t, x, y));
      } else if (isFunction(t)) {
        int argumentCount = argumentCount(t, stack);
        if (stack.size() < argumentCount) {
          throw error("Empty stack for function call");
        }
        StackValue result = applyFunction(t, stack, argumentCount);
        stack.subList(stack.size() - argumentCount, stack.size()).clear();
        stack.add(result);
      } else {
        // Dafny returns true on any other token (Open/Close/Comma never reach here in
        // well-formed RPN).
        return true;
      }
    }
    if (stack.size() == 1 && stack.get(0) instanceof BoolValue) {
      return ((BoolValue) stack.get(0)).value();
    }
    throw error("ended with bad stack");
  }

  private static StackValue stackValueFromValue(
    String name,
    Map<String, AttributeValue> values
  ) {
    AttributeValue value = values == null ? null : values.get(name);
    return value == null ? Absent.ABSENT : new AttributeStackValue(value);
  }

  // #name -> the real attribute looked up flatly in the item; otherwise the located path
  // value (Dafny StackValueFromAttr / StackValueFromItem / TermToAttr).
  private static StackValue stackValueFromAttribute(
    Token.Attribute attribute,
    Map<String, AttributeValue> item,
    Map<String, String> names
  ) {
    if (names != null && names.containsKey(attribute.text())) {
      AttributeValue value = item.get(names.get(attribute.text()));
      return value == null ? Absent.ABSENT : new AttributeStackValue(value);
    }
    return attribute
      .location()
      .terminalToAttribute(item)
      .<StackValue>map(AttributeStackValue::new)
      .orElse(Absent.ABSENT);
  }

  private static StackValue applyUnary(StackValue operand) {
    if (operand instanceof BoolValue) {
      BoolValue bool = (BoolValue) operand;
      return new BoolValue(!bool.value());
    }
    throw error("wrong type for Not");
  }

  private static StackValue applyBinary(Token operation, StackValue x, StackValue y) {
    if (isComparison(operation)) {
      if (x instanceof AttributeStackValue && y instanceof AttributeStackValue) {
        return new BoolValue(
          compare(operation, ((AttributeStackValue) x).value(), ((AttributeStackValue) y).value())
        );
      }
      throw error("wrong types for comparison");
    }
    if (x instanceof BoolValue && y instanceof BoolValue) {
      boolean left = ((BoolValue) x).value();
      boolean right = ((BoolValue) y).value();
      return new BoolValue(operation == Token.Symbol.AND ? left && right : left || right);
    }
    throw error("wrong types for boolean binary");
  }

  // Reads the top argumentCount stack entries (the caller removes them). Returns a boolean for a
  // predicate function, or a numeric string for size() (Dafny apply_function).
  private static StackValue applyFunction(
    Token function,
    List<StackValue> stack,
    int argumentCount
  ) {
    int topIndex = stack.size() - 1;
    if (function == Token.Symbol.BETWEEN) {
      StackValue middle = stack.get(stack.size() - 3);
      StackValue low = stack.get(stack.size() - 2);
      StackValue high = stack.get(topIndex);
      if (
        middle instanceof AttributeStackValue &&
        low instanceof AttributeStackValue &&
        high instanceof AttributeStackValue
      ) {
        AttributeValue m = ((AttributeStackValue) middle).value();
        return new BoolValue(
          attributeLe(((AttributeStackValue) low).value(), m) &&
          attributeLe(m, ((AttributeStackValue) high).value())
        );
      }
      throw error("Wrong Types for Between");
    }
    if (function == Token.Symbol.IN) {
      if (argumentCount == 0) {
        throw error("In has no args");
      }
      AttributeValue target = attributeValueOf(stack.get(stack.size() - argumentCount));
      for (int i = stack.size() - argumentCount + 1; i < stack.size(); i++) {
        if (attributeValueOf(stack.get(i)).equals(target)) {
          return new BoolValue(true);
        }
      }
      return new BoolValue(false);
    }
    if (function == Token.Symbol.ATTRIBUTE_EXISTS) {
      return new BoolValue(!(stack.get(topIndex) instanceof Absent));
    }
    if (function == Token.Symbol.ATTRIBUTE_NOT_EXISTS) {
      return new BoolValue(stack.get(topIndex) instanceof Absent);
    }
    if (function == Token.Symbol.ATTRIBUTE_TYPE) {
      return new BoolValue(
        attributeTypeToString(attributeValueOf(stack.get(stack.size() - 2)))
          .equals(attributeToString(attributeValueOf(stack.get(topIndex))))
      );
    }
    if (function == Token.Symbol.BEGINS_WITH) {
      StackValue haystack = stack.get(stack.size() - 2);
      StackValue needle = stack.get(topIndex);
      if (haystack instanceof AttributeStackValue && needle instanceof AttributeStackValue) {
        return new BoolValue(
          beginsWith(((AttributeStackValue) haystack).value(), ((AttributeStackValue) needle).value())
        );
      }
      throw error("Wrong Types for BeginsWith");
    }
    if (function == Token.Symbol.CONTAINS) {
      StackValue haystack = stack.get(stack.size() - 2);
      StackValue needle = stack.get(topIndex);
      if (haystack instanceof AttributeStackValue && needle instanceof AttributeStackValue) {
        return new BoolValue(
          doesContain(((AttributeStackValue) haystack).value(), ((AttributeStackValue) needle).value())
        );
      }
      throw error("Wrong Types for contains");
    }
    if (function == Token.Symbol.SIZE) {
      if (stack.get(topIndex) instanceof AttributeStackValue) {
        AttributeValue sized = ((AttributeStackValue) stack.get(topIndex)).value();
        return new AttributeStackValue(
          AttributeValue.fromN(Integer.toString(getSize(sized)))
        );
      }
      throw error("Wrong Types for Size");
    }
    return new BoolValue(true);
  }

  // Number of arguments a function pops: In takes every string currently atop the stack
  // (Dafny NumArgs / StringsFollowing); the rest are fixed-arity.
  private static int argumentCount(Token function, List<StackValue> stack) {
    if (function == Token.Symbol.BETWEEN) {
      return 3;
    }
    if (
      function == Token.Symbol.ATTRIBUTE_TYPE ||
      function == Token.Symbol.BEGINS_WITH ||
      function == Token.Symbol.CONTAINS
    ) {
      return 2;
    }
    if (
      function == Token.Symbol.ATTRIBUTE_EXISTS ||
      function == Token.Symbol.ATTRIBUTE_NOT_EXISTS ||
      function == Token.Symbol.SIZE
    ) {
      return 1;
    }
    if (function == Token.Symbol.IN) {
      int count = 0;
      for (
        int i = stack.size() - 1;
        i >= 0 && stack.get(i) instanceof AttributeStackValue;
        i--
      ) {
        count++;
      }
      return count;
    }
    return 0;
  }

  // --- comparison --------------------------------------------------------

  private static boolean compare(Token operation, AttributeValue x, AttributeValue y) {
    switch ((Token.Symbol) operation) {
      case EQ:
        return attributeEq(x, y);
      case NE:
        return !attributeEq(x, y);
      case LE:
        return attributeLe(x, y);
      case LT:
        return !attributeLe(y, x);
      case GE:
        return attributeLe(y, x);
      case GT:
        return !attributeLe(x, y);
      default:
        throw error("invalid comparison operator");
    }
  }

  // Numbers compare numerically; everything else by structural equality (Dafny AttributeEQ).
  private static boolean attributeEq(AttributeValue a, AttributeValue b) {
    if (
      a.type() == AttributeValue.Type.N && b.type() == AttributeValue.Type.N
    ) {
      return compareFloat(a.n(), b.n()) == 0;
    }
    return a.equals(b);
  }

  // Numbers numeric; strings surrogate-aware unicode; binary unsigned-lexicographic; mixed
  // or unorderable types are "not <=" (Dafny AttributeLE returns false).
  private static boolean attributeLe(AttributeValue a, AttributeValue b) {
    if (
      a.type() == AttributeValue.Type.N && b.type() == AttributeValue.Type.N
    ) {
      return compareFloat(a.n(), b.n()) <= 0;
    }
    if (
      a.type() == AttributeValue.Type.S && b.type() == AttributeValue.Type.S
    ) {
      return !unicodeLess(b.s(), a.s());
    }
    if (
      a.type() == AttributeValue.Type.B && b.type() == AttributeValue.Type.B
    ) {
      return (
        byteCompare(a.b().asByteArrayUnsafe(), b.b().asByteArrayUnsafe()) <= 0
      );
    }
    return false;
  }

  // A number that isn't valid fails the filter, which the request supplies, so the request is
  // reported: usually the number is one of the expression's values, though it can also be an
  // item's decrypted value.
  private static int compareFloat(String x, String y) {
    try {
      return FloatCompare.compareFloat(
        NumberNormalizer.normalizeNumber(x),
        NumberNormalizer.normalizeNumber(y)
      );
    } catch (InvalidItemException e) {
      throw UnsupportedRequestException.builder().message(e.getMessage()).cause(e).build();
    }
  }

  // Surrogate-aware code-unit comparison: with one surrogate pair, the high surrogate ranks
  // higher so comparison matches Unicode scalar order (Dafny UnicodeLess).
  private static boolean unicodeLess(String a, String b) {
    int n = Math.min(a.length(), b.length());
    for (int i = 0; i < n; i++) {
      char first = a.charAt(i);
      char second = b.charAt(i);
      if (first == second) {
        continue;
      }
      boolean firstIsHighSurrogate = isHighSurrogate(first);
      boolean secondIsHighSurrogate = isHighSurrogate(second);
      return firstIsHighSurrogate == secondIsHighSurrogate ? first < second : secondIsHighSurrogate;
    }
    return a.length() < b.length();
  }

  private static boolean isHighSurrogate(char character) {
    return character >= '\ud800' && character <= '\udbff';
  }

  // Unsigned lexicographic byte comparison; a shorter prefix sorts first.
  private static int byteCompare(byte[] a, byte[] b) {
    int n = Math.min(a.length, b.length);
    for (int i = 0; i < n; i++) {
      int comparison = Integer.compare(a[i] & 0xff, b[i] & 0xff);
      if (comparison != 0) {
        return comparison;
      }
    }
    return Integer.compare(a.length, b.length);
  }

  private static boolean beginsWith(
    AttributeValue haystack,
    AttributeValue needle
  ) {
    switch (haystack.type()) {
      case S:
        return needle.type() == AttributeValue.Type.S &&
        haystack.s().startsWith(needle.s());
      case N:
        return needle.type() == AttributeValue.Type.N &&
        haystack.n().startsWith(needle.n());
      case B:
        return needle.type() == AttributeValue.Type.B &&
        startsWith(
          haystack.b().asByteArrayUnsafe(),
          needle.b().asByteArrayUnsafe()
        );
      case L:
        return beginsWithList(haystack.l(), needle);
      default:
        return false;
    }
  }

  private static boolean beginsWithList(
    List<AttributeValue> list,
    AttributeValue needle
  ) {
    if (list.isEmpty()) {
      return false;
    }
    if (list.get(0).equals(needle)) {
      return true;
    }
    return needle.type() == AttributeValue.Type.L && isPrefix(needle.l(), list);
  }

  private static boolean doesContain(
    AttributeValue haystack,
    AttributeValue needle
  ) {
    switch (haystack.type()) {
      case S:
        return needle.type() == AttributeValue.Type.S &&
        haystack.s().contains(needle.s());
      case N:
        return needle.type() == AttributeValue.Type.N &&
        haystack.n().contains(needle.n());
      case B:
        return needle.type() == AttributeValue.Type.B &&
        indexOfBytes(
            haystack.b().asByteArrayUnsafe(),
            needle.b().asByteArrayUnsafe()
          ) >=
          0;
      case SS:
        return needle.type() == AttributeValue.Type.S &&
        haystack.ss().contains(needle.s());
      case NS:
        return needle.type() == AttributeValue.Type.N &&
        haystack.ns().contains(needle.n());
      case BS:
        return needle.type() == AttributeValue.Type.B &&
        haystack.bs().contains(needle.b());
      case L:
        return haystack.l().contains(needle);
      default:
        return false;
    }
  }

  private static boolean startsWith(byte[] haystack, byte[] needle) {
    if (needle.length > haystack.length) {
      return false;
    }
    for (int i = 0; i < needle.length; i++) {
      if (haystack[i] != needle[i]) {
        return false;
      }
    }
    return true;
  }

  private static int indexOfBytes(byte[] haystack, byte[] needle) {
    if (needle.length == 0) {
      return 0;
    }
    outer:for (int i = 0; i + needle.length <= haystack.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  private static boolean isPrefix(
    List<AttributeValue> prefix,
    List<AttributeValue> list
  ) {
    if (prefix.size() > list.size()) {
      return false;
    }
    return prefix.equals(list.subList(0, prefix.size()));
  }

  // The number of elements the value holds (Dafny GetSize): string/number length, or set,
  // list and map cardinality. NULL/BOOL count as 1.
  private static int getSize(AttributeValue value) {
    switch (value.type()) {
      case S:
        return value.s().length();
      case N:
        return value.n().length();
      case B:
        return value.b().asByteArrayUnsafe().length;
      case SS:
        return value.ss().size();
      case NS:
        return value.ns().size();
      case BS:
        return value.bs().size();
      case M:
        return value.m().size();
      case L:
        return value.l().size();
      default:
        return 1;
    }
  }

  // A located value as the attribute it is, or NULL for a boolean/absent entry (Dafny GetStr).
  private static AttributeValue attributeValueOf(StackValue stackValue) {
    return stackValue instanceof AttributeStackValue
      ? ((AttributeStackValue) stackValue).value()
      : AttributeValue.fromNul(true);
  }

  // The DynamoDB type code of a value (Dafny AttrTypeToStr); for attribute_type's left arg.
  private static String attributeTypeToString(AttributeValue value) {
    switch (value.type()) {
      case S:
        return "S";
      case N:
        return "N";
      case B:
        return "B";
      case SS:
        return "SS";
      case NS:
        return "NS";
      case BS:
        return "BS";
      case M:
        return "M";
      case L:
        return "L";
      case NUL:
        return "NULL";
      case BOOL:
        return "BOOL";
      default:
        return "";
    }
  }

  // The string carried by a value, else "" (Dafny AttrToStr); for attribute_type's type arg.
  private static String attributeToString(AttributeValue value) {
    switch (value.type()) {
      case S:
        return value.s();
      case N:
        return value.n();
      default:
        return "";
    }
  }

  // --- token classification (Dafny Precedence / Is*) --------------------

  private static int precedence(Token t) {
    if (t instanceof Token.Attribute || t instanceof Token.Value) {
      return 10;
    }
    switch ((Token.Symbol) t) {
      case OPEN:
      case CLOSE:
      case COMMA:
        return 11;
      case EQ:
      case NE:
      case LT:
      case GT:
      case LE:
      case GE:
        return 9;
      case IN:
        return 8;
      case BETWEEN:
        return 7;
      case ATTRIBUTE_EXISTS:
      case ATTRIBUTE_NOT_EXISTS:
      case ATTRIBUTE_TYPE:
      case BEGINS_WITH:
      case CONTAINS:
      case SIZE:
        return 6;
      case NOT:
        return 5;
      case AND:
        return 4;
      case OR:
        return 3;
      default:
        throw InternalException.builder().message("No precedence for token " + t).build();
    }
  }

  private static boolean isComparison(Token t) {
    return (
      t == Token.Symbol.EQ ||
      t == Token.Symbol.NE ||
      t == Token.Symbol.LT ||
      t == Token.Symbol.GT ||
      t == Token.Symbol.LE ||
      t == Token.Symbol.GE
    );
  }

  private static boolean isBinary(Token t) {
    return isComparison(t) || t == Token.Symbol.AND || t == Token.Symbol.OR;
  }

  private static boolean isVariable(Token t) {
    return t instanceof Token.Attribute || t instanceof Token.Value;
  }

  private static boolean isFunction(Token t) {
    return (
      t == Token.Symbol.BETWEEN ||
      t == Token.Symbol.IN ||
      t == Token.Symbol.ATTRIBUTE_EXISTS ||
      t == Token.Symbol.ATTRIBUTE_NOT_EXISTS ||
      t == Token.Symbol.ATTRIBUTE_TYPE ||
      t == Token.Symbol.BEGINS_WITH ||
      t == Token.Symbol.CONTAINS ||
      t == Token.Symbol.SIZE
    );
  }

  // The expression comes from the request, so a filter the DB-ESDK can't evaluate is a request it
  // can't serve.
  private static UnsupportedRequestException error(String message) {
    return UnsupportedRequestException.builder().message(message).build();
  }
}
