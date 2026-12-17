// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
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
    assertEquals("a.b", VirtualTransforms.apply(new VirtualTransform.Segments('.', 0, 2), "a.b.c"));
  }

  @Test
  void segmentKeepsEmptyPieces() {
    assertEquals("", VirtualTransforms.apply(new VirtualTransform.Segment('.', 1), "a..b"));
  }

  @Test
  void getValueConcatenatesTransformedParts() {
    VirtualFieldEvaluator field =
        VirtualFieldEvaluator.create(
            "v",
            Arrays.asList(
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("a"),
                    Arrays.asList(new VirtualTransform.Upper(), new VirtualTransform.Insert("-"))),
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("b"), Collections.emptyList())));
    Map<String, AttributeValue> item =
        TestMaps.mapOf("a", AttributeValue.fromS("foo"), "b", AttributeValue.fromS("bar"));
    assertEquals(Optional.of("FOO-bar"), field.getValue(item));
  }

  @Test
  void getValueAbsentWhenAnyPartMissing() {
    VirtualFieldEvaluator field =
        VirtualFieldEvaluator.create(
            "v",
            Arrays.asList(
                new VirtualFieldEvaluator.Part(TerminalLocation.make("a"), Collections.emptyList()),
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("b"), Collections.emptyList())));
    assertFalse(
        field.getValue(Collections.singletonMap("a", AttributeValue.fromS("foo"))).isPresent());
  }

  // TermLoc.dfy AttrValueToString: a number is its text, a binary can't be a string.
  @Test
  void getValueReadsANumberAsItsTextAndRejectsABinary() {
    VirtualFieldEvaluator field =
        VirtualFieldEvaluator.create(
            "v",
            Collections.singletonList(
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("a"), Collections.emptyList())));
    assertEquals(
        Optional.of("5"), field.getValue(Collections.singletonMap("a", AttributeValue.fromN("5"))));
    assertThrowsExactly(
        InvalidItemException.class,
        () ->
            field.getValue(
                Collections.singletonMap("a", AttributeValue.fromB(SdkBytes.fromUtf8String("x")))));
  }

  // An AttributeValue built with no member set has no Dafny counterpart; it fails the write like
  // a binary does instead of being skipped.
  @Test
  void getValueRejectsAnAttributeValueWithNoMemberSet() {
    VirtualFieldEvaluator field =
        VirtualFieldEvaluator.create(
            "v",
            Collections.singletonList(
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("a"), Collections.emptyList())));
    InvalidItemException thrown =
        assertThrowsExactly(
            InvalidItemException.class,
            () -> field.getValue(Collections.singletonMap("a", AttributeValue.builder().build())));
    assertEquals("Can't convert an attribute of unknown type to string.", thrown.getMessage());
  }

  // The remaining kinds TermLoc.dfy AttrValueToString can't convert.
  @Test
  void getValueRejectsSetsAndMaps() {
    VirtualFieldEvaluator field =
        VirtualFieldEvaluator.create(
            "v",
            Collections.singletonList(
                new VirtualFieldEvaluator.Part(
                    TerminalLocation.make("a"), Collections.emptyList())));
    List<AttributeValue> unconvertible =
        Arrays.asList(
            AttributeValue.fromSs(Collections.singletonList("x")),
            AttributeValue.fromNs(Collections.singletonList("1")),
            AttributeValue.fromBs(Collections.singletonList(SdkBytes.fromUtf8String("x"))),
            AttributeValue.fromM(Collections.singletonMap("k", AttributeValue.fromS("x"))));
    for (AttributeValue value : unconvertible) {
      assertThrowsExactly(
          InvalidItemException.class,
          () -> field.getValue(Collections.singletonMap("a", value)),
          value.type().toString());
    }
  }

  // Dafny's positions are unbounded, so the most negative int is beyond any string's length.
  @Test
  void theMostNegativeIntIsBeyondEveryString() {
    assertEquals(
        "", VirtualTransforms.apply(new VirtualTransform.Prefix(Integer.MIN_VALUE), "hello"));
    assertEquals(
        "", VirtualTransforms.apply(new VirtualTransform.Suffix(Integer.MIN_VALUE), "hello"));
    assertEquals(
        "", VirtualTransforms.apply(new VirtualTransform.Segment('.', Integer.MIN_VALUE), "a.b"));
  }
}
