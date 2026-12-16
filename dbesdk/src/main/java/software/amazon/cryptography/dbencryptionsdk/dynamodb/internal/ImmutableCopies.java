// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Unmodifiable copies that reject a null collection, element, key or value with a {@link
 * NullPointerException}, as Java 10's {@code List.copyOf}, {@code Set.copyOf} and {@code
 * Map.copyOf} do. The configuration builders rely on that rejection, so a caller's null element
 * still fails when it is set. The copies keep the source's iteration order.
 */
public final class ImmutableCopies {

  private ImmutableCopies() {}

  public static <T> List<T> list(Collection<? extends T> source) {
    List<T> copy = new ArrayList<>(source.size());
    for (T element : source) {
      copy.add(Objects.requireNonNull(element));
    }
    return Collections.unmodifiableList(copy);
  }

  public static <T> Set<T> set(Collection<? extends T> source) {
    Set<T> copy = new LinkedHashSet<>(source.size() * 2);
    for (T element : source) {
      copy.add(Objects.requireNonNull(element));
    }
    return Collections.unmodifiableSet(copy);
  }

  public static <K, V> Map<K, V> map(Map<? extends K, ? extends V> source) {
    Map<K, V> copy = new LinkedHashMap<>(source.size() * 2);
    for (Map.Entry<? extends K, ? extends V> entry : source.entrySet()) {
      copy.put(Objects.requireNonNull(entry.getKey()), Objects.requireNonNull(entry.getValue()));
    }
    return Collections.unmodifiableMap(copy);
  }
}
