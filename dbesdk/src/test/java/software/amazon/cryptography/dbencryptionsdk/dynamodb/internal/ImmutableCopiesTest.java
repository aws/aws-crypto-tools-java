// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ImmutableCopiesTest {

  @Test
  void aNullElementKeyOrValueFailsTheCopy() {
    assertThrowsExactly(
        NullPointerException.class, () -> ImmutableCopies.list(Arrays.asList("a", null)));
    assertThrowsExactly(
        NullPointerException.class, () -> ImmutableCopies.set(Arrays.asList("a", null)));
    assertThrowsExactly(
        NullPointerException.class, () -> ImmutableCopies.map(Collections.singletonMap(null, "v")));
    assertThrowsExactly(
        NullPointerException.class, () -> ImmutableCopies.map(Collections.singletonMap("k", null)));
  }

  @Test
  void askingACopyAboutNullFails() {
    List<String> list = ImmutableCopies.list(Collections.singletonList("a"));
    Set<String> set = ImmutableCopies.set(Collections.singletonList("a"));
    Map<String, String> map = ImmutableCopies.map(Collections.singletonMap("k", "v"));
    assertThrowsExactly(NullPointerException.class, () -> list.contains(null));
    assertThrowsExactly(NullPointerException.class, () -> list.indexOf(null));
    assertThrowsExactly(NullPointerException.class, () -> set.contains(null));
    assertThrowsExactly(NullPointerException.class, () -> map.get(null));
    assertThrowsExactly(NullPointerException.class, () -> map.containsKey(null));
    assertThrowsExactly(NullPointerException.class, () -> map.containsValue(null));
  }

  @Test
  void aCopyIsUnmodifiableAndIndependentOfItsSource() {
    List<String> source = new ArrayList<>(Arrays.asList("b", "a"));
    Map<String, String> sourceMap = new LinkedHashMap<>();
    sourceMap.put("y", "1");
    sourceMap.put("x", "2");
    List<String> list = ImmutableCopies.list(source);
    Map<String, String> map = ImmutableCopies.map(sourceMap);
    source.add("c");
    sourceMap.put("z", "3");
    assertEquals(Arrays.asList("b", "a"), list);
    assertEquals(Arrays.asList("y", "x"), new ArrayList<>(map.keySet()));
    assertThrowsExactly(UnsupportedOperationException.class, () -> list.add("c"));
    assertThrowsExactly(UnsupportedOperationException.class, () -> map.put("z", "3"));
    assertThrowsExactly(
        UnsupportedOperationException.class, () -> map.entrySet().iterator().next().setValue("3"));
    assertEquals(2, map.size());
  }

  @Test
  void aSetCopyKeepsTheSourceOrderAndIsUnmodifiable() {
    List<String> source = new ArrayList<>(Arrays.asList("c", "a", "b"));
    Set<String> set = ImmutableCopies.set(source);
    source.add("d");
    assertEquals(Arrays.asList("c", "a", "b"), new ArrayList<>(set));
    assertThrowsExactly(UnsupportedOperationException.class, () -> set.add("d"));
    Iterator<String> iterator = set.iterator();
    iterator.next();
    assertThrowsExactly(UnsupportedOperationException.class, iterator::remove);
  }
}
