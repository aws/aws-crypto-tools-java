// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualTransform;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ImmutableCopies;

/**
 * A virtual field: a value computed by concatenating, in order, the transformed
 * string value at each of its parts' locations. A faithful port of the Dafny
 * {@code DdbVirtualFields.GetVirtField} (see virtual.md).
 *
 * <p>The field evaluates to absent if any part's location is missing. A located value is read
 * as a string the way Dafny's {@code TermToString} reads it (see {@link #getValue}).
 */
public final class VirtualFieldEvaluator {

  /** One part: a source location and the transforms applied to its string value, in order. */
  public static final class Part {
    private final TerminalLocation location;
    private final List<VirtualTransform> transforms;

    public Part(TerminalLocation location, List<VirtualTransform> transforms) {
      transforms = ImmutableCopies.list(transforms);
      this.location = location;
      this.transforms = transforms;
    }

    public TerminalLocation location() {
      return location;
    }

    public List<VirtualTransform> transforms() {
      return transforms;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Part)) {
        return false;
      }
      Part that = (Part) other;
      return Objects.equals(location, that.location) && Objects.equals(transforms, that.transforms);
    }

    @Override
    public int hashCode() {
      return Objects.hash(location, transforms);
    }

    @Override
    public String toString() {
      return "Part[location=" + location + ", transforms=" + transforms + "]";
    }
  }

  private final String name;
  private final List<Part> parts;

  private VirtualFieldEvaluator(String name, List<Part> parts) {
    this.name = name;
    this.parts = parts;
  }

  public static VirtualFieldEvaluator create(String name, List<Part> parts) {
    return new VirtualFieldEvaluator(name, ImmutableCopies.list(parts));
  }

  public String name() {
    return name;
  }

  List<Part> parts() {
    return parts;
  }

  /**
   * The stored attributes this virtual field reads: the root key of each part's
   * location, in order (DdbVirtualFields {@code GetFields}). Used by a beacon to report
   * which item fields feed it.
   */
  public List<String> getFields() {
    List<String> fields = new ArrayList<>(parts.size());
    for (Part part : parts) {
      fields.add(part.location().rootKey());
    }
    return ImmutableCopies.list(fields);
  }

  /**
   * The virtual field's value for an item: each part's located value as a string (see
   * {@code TerminalLocation.terminalToString}) with its transforms applied in order, concatenated. Absent if
   * any part's location is absent.
   *
   * @throws InvalidItemException if a part's location holds a binary, a set, a list or a map
   */
  public Optional<String> getValue(Map<String, AttributeValue> item) {
    StringBuilder fieldValue = new StringBuilder();
    for (Part part : parts) {
      Optional<String> located = part.location().terminalToString(item);
      if (!located.isPresent()) {
        return Optional.empty();
      }
      String value = located.get();
      for (VirtualTransform transform : part.transforms()) {
        value = VirtualTransforms.apply(transform, value);
      }
      fieldValue.append(value);
    }
    return Optional.of(fieldValue.toString());
  }
}
