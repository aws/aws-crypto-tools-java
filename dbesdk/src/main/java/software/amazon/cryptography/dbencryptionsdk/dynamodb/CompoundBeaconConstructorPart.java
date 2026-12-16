// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Objects;
import java.util.Optional;

/**
 * One part of a {@link CompoundBeaconConstructor}, which the beacon value includes when the item
 * has it. A constructor is used only for an item that has all its required parts. The part must be
 * the one of its name listed in the beacon's parts or in {@link BeaconConfig}'s shared parts, or
 * equal to it.
 */
public final class CompoundBeaconConstructorPart {

  // Exactly one is set.
  private final EncryptedPart encryptedPart;
  private final SignedPart signedPart;
  private final boolean required;

  private CompoundBeaconConstructorPart(EncryptedPart encryptedPart, SignedPart signedPart, boolean required) {
    this.encryptedPart = encryptedPart;
    this.signedPart = signedPart;
    this.required = required;
  }

  /** {@code part}, which the item must have for this constructor to be used. */
  public static CompoundBeaconConstructorPart required(EncryptedPart part) {
    return new CompoundBeaconConstructorPart(Objects.requireNonNull(part, "part"), null, true);
  }

  /** {@code part}, which the item must have for this constructor to be used. */
  public static CompoundBeaconConstructorPart required(SignedPart part) {
    return new CompoundBeaconConstructorPart(null, Objects.requireNonNull(part, "part"), true);
  }

  /** {@code part}, included when the item has it. */
  public static CompoundBeaconConstructorPart optional(EncryptedPart part) {
    return new CompoundBeaconConstructorPart(Objects.requireNonNull(part, "part"), null, false);
  }

  /** {@code part}, included when the item has it. */
  public static CompoundBeaconConstructorPart optional(SignedPart part) {
    return new CompoundBeaconConstructorPart(null, Objects.requireNonNull(part, "part"), false);
  }

  /** The name of the part: the signed part's name, or the encrypted part's beacon name. */
  public String name() {
    return signedPart != null ? signedPart.name() : encryptedPart.beacon().name();
  }

  /** The encrypted part; empty when the part is a signed part. */
  public Optional<EncryptedPart> encryptedPart() {
    return Optional.ofNullable(encryptedPart);
  }

  /** The signed part; empty when the part is an encrypted part. */
  public Optional<SignedPart> signedPart() {
    return Optional.ofNullable(signedPart);
  }

  /** Whether an item must have this part for the constructor to be used. */
  public boolean isRequired() {
    return required;
  }

  /** Equal when the parts are equal and both are required or both optional. */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof CompoundBeaconConstructorPart)) {
      return false;
    }
    CompoundBeaconConstructorPart other = (CompoundBeaconConstructorPart) o;
    return (
      Objects.equals(encryptedPart, other.encryptedPart) &&
      Objects.equals(signedPart, other.signedPart) &&
      required == other.required
    );
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + Objects.hashCode(encryptedPart);
    hashCode = 31 * hashCode + Objects.hashCode(signedPart);
    hashCode = 31 * hashCode + Boolean.hashCode(required);
    return hashCode;
  }

  @Override
  public String toString() {
    return ModelToString
      .of("CompoundBeaconConstructorPart")
      .add("encryptedPart", encryptedPart)
      .add("signedPart", signedPart)
      .add("required", required)
      .build();
  }
}
