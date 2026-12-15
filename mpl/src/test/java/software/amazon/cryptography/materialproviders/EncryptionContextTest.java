// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class EncryptionContextTest {

  @Test
  void fromMapHoldsThePairs() {
    Map<String, String> pairs = new HashMap<>();
    pairs.put("tenant", "42");
    pairs.put("purpose", "test");
    EncryptionContext context = EncryptionContext.fromMap(pairs);
    assertEquals(2, context.size());
    assertEquals("42", context.get("tenant"));
    assertEquals("test", context.get("purpose"));
    assertTrue(EncryptionContext.fromMap(Collections.<String, String>emptyMap()).isEmpty());
  }

  @Test
  void emptyIsOneSharedEmptyContext() {
    assertTrue(EncryptionContext.empty().isEmpty());
    assertSame(EncryptionContext.empty(), EncryptionContext.empty());
  }

  @Test
  void fromMapCopiesAndReturnsAContextAsIs() {
    Map<String, String> source = new HashMap<>();
    source.put("k", "v");
    EncryptionContext context = EncryptionContext.fromMap(source);
    source.put("k", "changed");
    source.put("other", "x");
    assertEquals(Collections.singletonMap("k", "v"), context);
    assertSame(context, EncryptionContext.fromMap(context));
  }

  @Test
  void withReturnsANewContext() {
    EncryptionContext original = Contexts.of("a", "1");
    EncryptionContext added = original.with("b", "2");
    EncryptionContext replaced = original.with("a", "3");
    assertEquals(Contexts.of("a", "1"), original);
    assertEquals(Contexts.of("a", "1", "b", "2"), added);
    assertEquals(Contexts.of("a", "3"), replaced);
  }

  @Test
  void isImmutable() {
    EncryptionContext context = Contexts.of("k", "v");
    assertThrows(UnsupportedOperationException.class, () -> context.put("x", "y"));
    assertThrows(UnsupportedOperationException.class, () -> context.remove("k"));
    assertThrows(UnsupportedOperationException.class, () -> context.keySet().clear());
    assertThrows(
        UnsupportedOperationException.class,
        () -> context.entrySet().iterator().next().setValue("x"));
    assertEquals("v", context.get("k"));
  }

  @Test
  void equalsAnyMapWithTheSamePairs() {
    Map<String, String> plain = Collections.singletonMap("k", "v");
    assertEquals(plain, Contexts.of("k", "v"));
    assertEquals(Contexts.of("k", "v"), plain);
    assertEquals(plain.hashCode(), Contexts.of("k", "v").hashCode());
  }

  @Test
  void iteratesInUtf8ByteOrderNotStringOrder() {
    // As strings, U+FFFF sorts after U+1F600 (a surrogate pair starting D83D); as UTF-8, EF BF BF
    // sorts before F0.
    EncryptionContext context = Contexts.of("\ud83d\ude00", "1", "\uffff", "2", "b", "3", "a", "4");
    assertEquals(
        Arrays.asList("a", "b", "\uffff", "\ud83d\ude00"),
        Arrays.asList(context.keySet().toArray()));
  }

  @Test
  void lookupsOfImpossibleKeysFindNothing() {
    EncryptionContext context = Contexts.of("k", "v");
    assertNull(context.get("\ud800"));
    assertFalse(context.containsKey("\ud800"));
    // Typed as Object, as a caller holding a Map<?, ?> would pass it.
    Object notAString = 42;
    assertNull(context.get(notAString));
    assertFalse(context.containsKey(notAString));
    assertNull(context.get(null));
    assertFalse(context.containsKey(null));
    assertTrue(context.containsKey("k"));
  }

  @Test
  void rejectsKeysAndValuesThatAreNotWellFormedUtf16() {
    String message = "Encryption context keys and values must be well-formed UTF-16";
    assertEquals(
        message,
        assertThrows(ValidationException.class, () -> Contexts.of("\ud800", "v")).getMessage());
    assertEquals(
        message,
        assertThrows(ValidationException.class, () -> Contexts.of("k", "a\ud83d")).getMessage());
    assertThrows(ValidationException.class, () -> EncryptionContext.empty().with("\ud800", "v"));
    assertThrows(ValidationException.class, () -> EncryptionContext.empty().with("k", "\udc00"));
  }

  @Test
  void rejectsNulls() {
    assertThrows(NullPointerException.class, () -> EncryptionContext.fromMap(null));
    assertThrows(NullPointerException.class, () -> Contexts.of(null, "v"));
    assertThrows(NullPointerException.class, () -> Contexts.of("k", null));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().with(null, "v"));
    assertThrows(NullPointerException.class, () -> EncryptionContext.empty().with("k", null));
  }
}
