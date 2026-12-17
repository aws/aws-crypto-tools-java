// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * One way to build a {@link CompoundBeacon}'s value: its parts, in the order they are written. A
 * beacon tries its constructors in order and uses the first whose required parts the item has.
 */
public final class CompoundBeaconConstructor {

  private final List<CompoundBeaconConstructorPart> parts;

  private CompoundBeaconConstructor(List<CompoundBeaconConstructorPart> parts) {
    this.parts = parts;
  }

  /**
   * A constructor that builds the beacon from {@code parts}, in order.
   *
   * @throws InvalidConfigurationException if {@code parts} is empty
   */
  public static CompoundBeaconConstructor of(CompoundBeaconConstructorPart... parts) {
    return of(Arrays.asList(parts));
  }

  /** As {@link #of(CompoundBeaconConstructorPart...)}. */
  public static CompoundBeaconConstructor of(List<CompoundBeaconConstructorPart> parts) {
    return new CompoundBeaconConstructor(ImmutableCopies.list(Required.nonEmpty(parts, "parts")));
  }

  /** The parts, in order. Unmodifiable. */
  public List<CompoundBeaconConstructorPart> parts() {
    return parts;
  }

  /** Equal when the parts are equal, in order. */
  @Override
  public boolean equals(Object o) {
    return this == o
        || (o instanceof CompoundBeaconConstructor
            && parts.equals(((CompoundBeaconConstructor) o).parts));
  }

  @Override
  public int hashCode() {
    return parts.hashCode();
  }

  @Override
  public String toString() {
    return ModelToString.of("CompoundBeaconConstructor").add("parts", parts).build();
  }
}
