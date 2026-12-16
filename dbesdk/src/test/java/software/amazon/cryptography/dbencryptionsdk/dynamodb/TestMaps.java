// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Map literals for tests, which compile on Java 8 where {@code Map.of} does not exist. Like {@code
 * Map.of}, they reject a null key or value and a repeated key, and the result is unmodifiable; unlike
 * it, they iterate in the order written.
 */
public final class TestMaps {

  private TestMaps() {}

  public static <K, V> Map<K, V> mapOf(K k1, V v1, K k2, V v2) {
    Map<K, V> map = new LinkedHashMap<>();
    put(map, k1, v1);
    put(map, k2, v2);
    return Collections.unmodifiableMap(map);
  }

  public static <K, V> Map<K, V> mapOf(K k1, V v1, K k2, V v2, K k3, V v3) {
    Map<K, V> map = new LinkedHashMap<>();
    put(map, k1, v1);
    put(map, k2, v2);
    put(map, k3, v3);
    return Collections.unmodifiableMap(map);
  }

  public static <K, V> Map<K, V> mapOf(K k1, V v1, K k2, V v2, K k3, V v3, K k4, V v4) {
    Map<K, V> map = new LinkedHashMap<>();
    put(map, k1, v1);
    put(map, k2, v2);
    put(map, k3, v3);
    put(map, k4, v4);
    return Collections.unmodifiableMap(map);
  }

  public static <K, V> Map<K, V> mapOf(K k1, V v1, K k2, V v2, K k3, V v3, K k4, V v4, K k5, V v5) {
    Map<K, V> map = new LinkedHashMap<>();
    put(map, k1, v1);
    put(map, k2, v2);
    put(map, k3, v3);
    put(map, k4, v4);
    put(map, k5, v5);
    return Collections.unmodifiableMap(map);
  }

  public static <K, V> Map<K, V> mapOf(
    K k1, V v1, K k2, V v2, K k3, V v3, K k4, V v4, K k5, V v5, K k6, V v6
  ) {
    Map<K, V> map = new LinkedHashMap<>();
    put(map, k1, v1);
    put(map, k2, v2);
    put(map, k3, v3);
    put(map, k4, v4);
    put(map, k5, v5);
    put(map, k6, v6);
    return Collections.unmodifiableMap(map);
  }

  public static <K, V> Map.Entry<K, V> entry(K key, V value) {
    return new AbstractMap.SimpleImmutableEntry<>(
      Objects.requireNonNull(key),
      Objects.requireNonNull(value)
    );
  }

  @SafeVarargs
  public static <K, V> Map<K, V> ofEntries(Map.Entry<? extends K, ? extends V>... entries) {
    Map<K, V> map = new LinkedHashMap<>();
    for (Map.Entry<? extends K, ? extends V> entry : entries) {
      put(map, entry.getKey(), entry.getValue());
    }
    return Collections.unmodifiableMap(map);
  }

  private static <K, V> void put(Map<K, V> map, K key, V value) {
    if (map.put(Objects.requireNonNull(key), Objects.requireNonNull(value)) != null) {
      throw new IllegalArgumentException("duplicate key: " + key);
    }
  }
}
