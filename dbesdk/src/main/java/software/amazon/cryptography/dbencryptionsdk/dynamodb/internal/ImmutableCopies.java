// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import java.util.AbstractList;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.RandomAccess;
import java.util.Set;

/**
 * Unmodifiable copies that behave as Java 10's {@code List.copyOf}, {@code Set.copyOf} and {@code
 * Map.copyOf} do with nulls: a null collection, element, key or value fails the copy with a {@link
 * NullPointerException}, and so does asking a copy whether it holds null. The configuration
 * builders rely on the first, so a caller's null element still fails when it is set. The transforms
 * rely on the second: their table maps reject a request with no table name instead of treating it
 * as a table with no configuration, whose items pass through unencrypted. The copies keep the
 * source's iteration order.
 */
public final class ImmutableCopies {

  private ImmutableCopies() {}

  public static <T> List<T> list(Collection<? extends T> source) {
    List<T> copy = new ArrayList<>(source.size());
    for (T element : source) {
      copy.add(Objects.requireNonNull(element));
    }
    return new NullHostileList<>(copy);
  }

  public static <T> Set<T> set(Collection<? extends T> source) {
    Set<T> copy = new LinkedHashSet<>(source.size() * 2);
    for (T element : source) {
      copy.add(Objects.requireNonNull(element));
    }
    return new NullHostileSet<>(copy);
  }

  public static <K, V> Map<K, V> map(Map<? extends K, ? extends V> source) {
    Map<K, V> copy = new LinkedHashMap<>(source.size() * 2);
    for (Map.Entry<? extends K, ? extends V> entry : source.entrySet()) {
      copy.put(Objects.requireNonNull(entry.getKey()), Objects.requireNonNull(entry.getValue()));
    }
    return new NullHostileMap<>(copy);
  }

  private static final class NullHostileList<T> extends AbstractList<T> implements RandomAccess {

    private final List<T> elements;

    NullHostileList(List<T> elements) {
      this.elements = elements;
    }

    @Override
    public T get(int index) {
      return elements.get(index);
    }

    @Override
    public int size() {
      return elements.size();
    }

    @Override
    public int indexOf(Object element) {
      return super.indexOf(Objects.requireNonNull(element));
    }

    @Override
    public int lastIndexOf(Object element) {
      return super.lastIndexOf(Objects.requireNonNull(element));
    }

    @Override
    public boolean contains(Object element) {
      return indexOf(element) >= 0;
    }
  }

  private static final class NullHostileSet<T> extends AbstractSet<T> {

    private final Set<T> elements;

    NullHostileSet(Set<T> elements) {
      this.elements = elements;
    }

    @Override
    public Iterator<T> iterator() {
      return Collections.unmodifiableSet(elements).iterator();
    }

    @Override
    public int size() {
      return elements.size();
    }

    @Override
    public boolean contains(Object element) {
      return elements.contains(Objects.requireNonNull(element));
    }
  }

  private static final class NullHostileMap<K, V> extends AbstractMap<K, V> {

    private final Map<K, V> entries;

    NullHostileMap(Map<K, V> entries) {
      this.entries = entries;
    }

    @Override
    public Set<Map.Entry<K, V>> entrySet() {
      return Collections.unmodifiableMap(entries).entrySet();
    }

    @Override
    public int size() {
      return entries.size();
    }

    @Override
    public V get(Object key) {
      return entries.get(Objects.requireNonNull(key));
    }

    @Override
    public boolean containsKey(Object key) {
      return entries.containsKey(Objects.requireNonNull(key));
    }

    @Override
    public boolean containsValue(Object value) {
      return entries.containsValue(Objects.requireNonNull(value));
    }
  }
}
