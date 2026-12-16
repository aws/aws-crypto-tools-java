// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualTransform;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;

class VirtualFieldEvaluatorTest {

  @Test
  void prefixSuffixHandleNegativeLengths() {
    assertEquals("hel", VirtualTransforms.apply(new VirtualTransform.Prefix(3), "hello"));
    assertEquals("hell", VirtualTransforms.apply(new VirtualTransform.Prefix(-1), "hello"));
    assertEquals("lo", VirtualTransforms.apply(new VirtualTransform.Suffix(2), "hello"));
    assertEquals("ello", VirtualTransforms.apply(new VirtualTransform.Suffix(-1), "hello"));
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Prefix(-9), "hi"));
  }

  @Test
  void substringUsesPositionalIndexing() {
    assertEquals("ell", VirtualTransforms.apply(new VirtualTransform.Substring(1, 4), "hello"));
    assertEquals("l", VirtualTransforms.apply(new VirtualTransform.Substring(-2, 5), "hello"));
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Substring(3, 1), "hello"));
  }

  @Test
  void segmentAndSegmentsSplitOnChar() {
    assertEquals("b", VirtualTransforms.apply(new VirtualTransform.Segment('.', 1), "a.b.c"));
    assertEquals("c", VirtualTransforms.apply(new VirtualTransform.Segment('.', -1), "a.b.c"));
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Segment('.', 9), "a.b.c"));
    assertEquals(
      "a.b",
      VirtualTransforms.apply(new VirtualTransform.Segments('.', 0, 2), "a.b.c")
    );
  }

  @Test
  void segmentKeepsEmptyPieces() {
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Segment('.', 1), "a..b"));
  }

  @Test
  void getValueConcatenatesTransformedParts() {
    VirtualFieldEvaluator field = VirtualFieldEvaluator.create(
      "v",
      List.of(
        new VirtualFieldEvaluator.Part(
          TerminalLocation.make("a"),
          List.of(
            new VirtualTransform.Upper(),
            new VirtualTransform.Insert("-")
          )
        ),
        new VirtualFieldEvaluator.Part(TerminalLocation.make("b"), List.of())
      )
    );
    Map<String, AttributeValue> item = Map.of(
      "a",
      AttributeValue.fromS("foo"),
      "b",
      AttributeValue.fromS("bar")
    );
    assertEquals(Optional.of("FOO-bar"), field.getValue(item));
  }

  @Test
  void getValueAbsentWhenAnyPartMissing() {
    VirtualFieldEvaluator field = VirtualFieldEvaluator.create(
      "v",
      List.of(
        new VirtualFieldEvaluator.Part(TerminalLocation.make("a"), List.of()),
        new VirtualFieldEvaluator.Part(TerminalLocation.make("b"), List.of())
      )
    );
    assertTrue(
      field.getValue(Map.of("a", AttributeValue.fromS("foo"))).isEmpty()
    );
  }

  // TermLoc.dfy AttrValueToString: a number is its text, a binary can't be a string.
  @Test
  void getValueReadsANumberAsItsTextAndRejectsABinary() {
    VirtualFieldEvaluator field = VirtualFieldEvaluator.create(
      "v",
      List.of(new VirtualFieldEvaluator.Part(TerminalLocation.make("a"), List.of()))
    );
    assertEquals(Optional.of("5"), field.getValue(Map.of("a", AttributeValue.fromN("5"))));
    assertThrowsExactly(
      InvalidItemException.class,
      () -> field.getValue(Map.of("a", AttributeValue.fromB(SdkBytes.fromUtf8String("x"))))
    );
  }

  // An AttributeValue built with no member set has no Dafny counterpart; it fails the write like
  // a binary does instead of being skipped.
  @Test
  void getValueRejectsAnAttributeValueWithNoMemberSet() {
    VirtualFieldEvaluator field = VirtualFieldEvaluator.create(
      "v",
      List.of(new VirtualFieldEvaluator.Part(TerminalLocation.make("a"), List.of()))
    );
    InvalidItemException thrown = assertThrowsExactly(
      InvalidItemException.class,
      () -> field.getValue(Map.of("a", AttributeValue.builder().build()))
    );
    assertEquals("Can't convert an attribute of unknown type to string.", thrown.getMessage());
  }

  // The remaining kinds TermLoc.dfy AttrValueToString can't convert.
  @Test
  void getValueRejectsSetsAndMaps() {
    VirtualFieldEvaluator field = VirtualFieldEvaluator.create(
      "v",
      List.of(new VirtualFieldEvaluator.Part(TerminalLocation.make("a"), List.of()))
    );
    List<AttributeValue> unconvertible = List.of(
      AttributeValue.fromSs(List.of("x")),
      AttributeValue.fromNs(List.of("1")),
      AttributeValue.fromBs(List.of(SdkBytes.fromUtf8String("x"))),
      AttributeValue.fromM(Map.of("k", AttributeValue.fromS("x")))
    );
    for (AttributeValue value : unconvertible) {
      assertThrowsExactly(
        InvalidItemException.class,
        () -> field.getValue(Map.of("a", value)),
        value.type().toString()
      );
    }
  }

  // Dafny's positions are unbounded, so the most negative int is beyond any string's length.
  @Test
  void theMostNegativeIntIsBeyondEveryString() {
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Prefix(Integer.MIN_VALUE), "hello"));
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Suffix(Integer.MIN_VALUE), "hello"));
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Segment('.', Integer.MIN_VALUE), "a.b"));
  }
}
