// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class EncryptionContextTest {

  private static final String UNPAIRED_SURROGATE_MESSAGE =
      "Encryption context keys and values must not contain unpaired surrogate characters,"
          + " which have no UTF-8 encoding";

  @Test
  void fromMapHoldsThePairs() {
    Map<String, String> pairs = new HashMap<>();
    pairs.put("tenant", "42");
    pairs.put("purpose", "test");
    EncryptionContext context = EncryptionContext.fromMap(pairs);
    assertEquals(2, context.size());
    assertFalse(context.isEmpty());
    assertEquals(Optional.of("42"), context.get("tenant"));
    assertEquals(Optional.of("test"), context.get("purpose"));
    assertEquals(Optional.empty(), context.get("missing"));
    assertTrue(context.containsKey("tenant"));
    assertFalse(context.containsKey("missing"));
    assertEquals(pairs, context.asMap());
  }

  @Test
  void anEmptyMapGivesTheEmptyContext() {
    assertTrue(EncryptionContext.empty().isEmpty());
    assertEquals(0, EncryptionContext.empty().size());
    assertEquals(EncryptionContext.empty(), EncryptionContext.fromMap(Collections.emptyMap()));
  }

  @Test
  void fromMapCopies() {
    Map<String, String> source = new HashMap<>();
    source.put("k", "v");
    EncryptionContext context = EncryptionContext.fromMap(source);
    source.put("k", "changed");
    source.put("other", "x");
    assertEquals(Collections.singletonMap("k", "v"), context.asMap());
  }

  @Test
  void withReturnsANewContext() {
    EncryptionContext original = Contexts.of("a", "1");
    assertEquals(Contexts.of("a", "1", "b", "2"), original.with("b", "2"));
    assertEquals(Contexts.of("a", "3"), original.with("a", "3"));
    assertEquals(Contexts.of("a", "1"), original);
  }

  @Test
  void asMapIsUnmodifiable() {
    Map<String, String> view = Contexts.of("k", "v").asMap();
    assertThrows(UnsupportedOperationException.class, () -> view.put("x", "y"));
    assertThrows(UnsupportedOperationException.class, () -> view.remove("k"));
    assertThrows(UnsupportedOperationException.class, () -> view.keySet().clear());
    assertThrows(
        UnsupportedOperationException.class, () -> view.entrySet().iterator().next().setValue("x"));
  }

  @Test
  void asMapLookupsNeverThrow() {
    Map<String, String> view = Contexts.of("k", "v").asMap();
    // Typed as Object, as a caller holding a Map<?, ?> would pass it.
    Object notAString = 42;
    assertEquals(null, view.get(notAString));
    assertFalse(view.containsKey(notAString));
    assertFalse(view.keySet().contains(notAString));
    assertFalse(view.entrySet().contains(new java.util.AbstractMap.SimpleEntry<>(notAString, "v")));
    assertFalse(view.containsKey("\ud800"));
    assertTrue(view.entrySet().contains(new java.util.AbstractMap.SimpleEntry<>("k", "v")));
  }

  @Test
  void keysAreInUtf8ByteOrderNotStringOrder() {
    // As strings, U+FFFF sorts after U+1F600 (a surrogate pair starting D83D); as UTF-8, EF BF BF
    // sorts before F0.
    EncryptionContext context = Contexts.of("\ud83d\ude00", "1", "\uffff", "2", "b", "3", "a", "4");
    assertEquals(
        Arrays.asList("a", "b", "\uffff", "\ud83d\ude00"),
        Arrays.asList(context.asMap().keySet().toArray()));
  }

  @Test
  void equalsOnlyAContextWithTheSamePairs() {
    assertEquals(Contexts.of("k", "v"), Contexts.of("k", "v"));
    assertEquals(Contexts.of("k", "v").hashCode(), Contexts.of("k", "v").hashCode());
    assertNotEquals(Contexts.of("k", "v"), Contexts.of("k", "w"));
    // Different contexts can share a hash code, but these must not: the hash reads the pairs.
    assertNotEquals(Contexts.of("k", "v").hashCode(), Contexts.of("k", "w").hashCode());
    assertNotEquals(Contexts.of("k", "v"), Contexts.of("k", "v").asMap());
  }

  @Test
  void toStringListsKeysButNotValues() {
    String text = Contexts.of("tenant", "secret-ish-42", "purpose", "x").toString();
    assertEquals("EncryptionContext[purpose, tenant]", text);
  }

  @Test
  void rejectsUnpairedSurrogates() {
    for (String bad : new String[] {"\ud800", "a\udc00", "\ud83d", "\udc00\ud800"}) {
      assertEquals(
          UNPAIRED_SURROGATE_MESSAGE,
          assertThrows(ValidationException.class, () -> Contexts.of(bad, "v")).getMessage(),
          bad);
      assertThrows(ValidationException.class, () -> Contexts.of("k", bad), bad);
      assertThrows(ValidationException.class, () -> EncryptionContext.empty().with(bad, "v"), bad);
      assertThrows(ValidationException.class, () -> EncryptionContext.empty().with("k", bad), bad);
    }
  }

  @Test
  void rejectsNulls() {
    assertThrows(NullPointerException.class, () -> EncryptionContext.fromMap(null));
    assertThrows(NullPointerException.class, () -> Contexts.of(null, "v"));
    assertThrows(NullPointerException.class, () -> Contexts.of("k", null));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().with(null, "v"));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().with("k", null));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().get(null));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().containsKey(null));
  }
}
