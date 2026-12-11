// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;

/**
 * A table's searchable encryption: its beacons, the virtual fields and shared parts they use, and
 * where the beacon key comes from. Set it with {@link DynamoDbTableEncryptionConfig.Builder#beaconConfig}.
 *
 * <p>The checks that need the table's {@link ItemEncryptionSchema}, such as that a standard beacon
 * covers an encrypted attribute, run when an interceptor or transforms client is built from the
 * table configuration.
 */
public final class BeaconConfig {

  private final List<StandardBeacon> standardBeacons;
  private final List<CompoundBeacon> compoundBeacons;
  private final List<VirtualField> virtualFields;
  private final List<EncryptedPart> encryptedParts;
  private final List<SignedPart> signedParts;
  private final KeyStore keyStore;
  private final BeaconKeySource keySource;

  private BeaconConfig(Builder builder) {
    this.standardBeacons = builder.standardBeacons;
    this.compoundBeacons = Required.optionalList(builder.compoundBeacons, "compoundBeacons");
    this.virtualFields = Required.optionalList(builder.virtualFields, "virtualFields");
    this.encryptedParts = Required.optionalList(builder.encryptedParts, "encryptedParts");
    this.signedParts = Required.optionalList(builder.signedParts, "signedParts");
    this.keyStore = builder.keyStore;
    this.keySource = builder.keySource;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A builder holding this configuration's values; a list that was never set stays unset. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.standardBeacons = standardBeacons;
    builder.compoundBeacons = compoundBeacons.isEmpty() ? null : compoundBeacons;
    builder.virtualFields = virtualFields.isEmpty() ? null : virtualFields;
    builder.encryptedParts = encryptedParts.isEmpty() ? null : encryptedParts;
    builder.signedParts = signedParts.isEmpty() ? null : signedParts;
    builder.keyStore = keyStore;
    builder.keySource = keySource;
    return builder;
  }

  /** Unmodifiable. */
  public List<StandardBeacon> standardBeacons() {
    return standardBeacons;
  }

  /** Unmodifiable. */
  public List<CompoundBeacon> compoundBeacons() {
    return compoundBeacons;
  }

  /** Unmodifiable. */
  public List<VirtualField> virtualFields() {
    return virtualFields;
  }

  /** The encrypted parts any compound beacon's constructors may name. Unmodifiable. */
  public List<EncryptedPart> encryptedParts() {
    return encryptedParts;
  }

  /** The signed parts any compound beacon's constructors may name. Unmodifiable. */
  public List<SignedPart> signedParts() {
    return signedParts;
  }

  /** The key store that holds the beacon keys. */
  public KeyStore keyStore() {
    return keyStore;
  }

  public BeaconKeySource keySource() {
    return keySource;
  }

  /**
   * Equal when the lists, in order, and the key sources are equal and the key store is the same
   * object: a key store has no value equality of its own, so it compares by identity.
   */
  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof BeaconConfig other)) {
      return false;
    }
    return (
      standardBeacons.equals(other.standardBeacons) &&
      compoundBeacons.equals(other.compoundBeacons) &&
      virtualFields.equals(other.virtualFields) &&
      encryptedParts.equals(other.encryptedParts) &&
      signedParts.equals(other.signedParts) &&
      keyStore == other.keyStore &&
      keySource.equals(other.keySource)
    );
  }

  @Override
  public int hashCode() {
    int hashCode = 1;
    hashCode = 31 * hashCode + standardBeacons.hashCode();
    hashCode = 31 * hashCode + compoundBeacons.hashCode();
    hashCode = 31 * hashCode + virtualFields.hashCode();
    hashCode = 31 * hashCode + encryptedParts.hashCode();
    hashCode = 31 * hashCode + signedParts.hashCode();
    hashCode = 31 * hashCode + System.identityHashCode(keyStore);
    hashCode = 31 * hashCode + keySource.hashCode();
    return hashCode;
  }

  /** Names the key store by its class and leaves out the lists that were never set. */
  @Override
  public String toString() {
    return ModelToString
      .of("BeaconConfig")
      .add("standardBeacons", standardBeacons)
      .add("compoundBeacons", compoundBeacons.isEmpty() ? null : compoundBeacons)
      .add("virtualFields", virtualFields.isEmpty() ? null : virtualFields)
      .add("encryptedParts", encryptedParts.isEmpty() ? null : encryptedParts)
      .add("signedParts", signedParts.isEmpty() ? null : signedParts)
      .addComponent("keyStore", keyStore)
      .add("keySource", keySource)
      .build();
  }

  /** Builds a {@link BeaconConfig}; a standard beacon, the key store and the key source are required. */
  public static final class Builder {

    private List<StandardBeacon> standardBeacons;
    private List<CompoundBeacon> compoundBeacons;
    private List<VirtualField> virtualFields;
    private List<EncryptedPart> encryptedParts;
    private List<SignedPart> signedParts;
    private KeyStore keyStore;
    private BeaconKeySource keySource;

    private Builder() {}

    /** Required: at least one. */
    public Builder standardBeacons(StandardBeacon... standardBeacons) {
      return standardBeacons(Arrays.asList(standardBeacons));
    }

    public Builder standardBeacons(Collection<StandardBeacon> standardBeacons) {
      this.standardBeacons = List.copyOf(standardBeacons);
      return this;
    }

    public Builder compoundBeacons(CompoundBeacon... compoundBeacons) {
      return compoundBeacons(Arrays.asList(compoundBeacons));
    }

    public Builder compoundBeacons(Collection<CompoundBeacon> compoundBeacons) {
      this.compoundBeacons = List.copyOf(compoundBeacons);
      return this;
    }

    public Builder virtualFields(VirtualField... virtualFields) {
      return virtualFields(Arrays.asList(virtualFields));
    }

    public Builder virtualFields(Collection<VirtualField> virtualFields) {
      this.virtualFields = List.copyOf(virtualFields);
      return this;
    }

    /** Encrypted parts that any compound beacon's constructors may name. */
    public Builder encryptedParts(EncryptedPart... encryptedParts) {
      return encryptedParts(Arrays.asList(encryptedParts));
    }

    public Builder encryptedParts(Collection<EncryptedPart> encryptedParts) {
      this.encryptedParts = List.copyOf(encryptedParts);
      return this;
    }

    /** Signed parts that any compound beacon's constructors may name. */
    public Builder signedParts(SignedPart... signedParts) {
      return signedParts(Arrays.asList(signedParts));
    }

    public Builder signedParts(Collection<SignedPart> signedParts) {
      this.signedParts = List.copyOf(signedParts);
      return this;
    }

    /** Required: the key store that holds the beacon keys. */
    public Builder keyStore(KeyStore keyStore) {
      this.keyStore = keyStore;
      return this;
    }

    /** Required: which beacon key to use. */
    public Builder keySource(BeaconKeySource keySource) {
      this.keySource = keySource;
      return this;
    }

    /**
     * @throws InvalidConfigurationException if there is no standard beacon; the key store or key
     *     source is unset; another list was set empty; a beacon or part passed to a style, an
     *     encrypted part or a constructor differs from the one listed here under its name; a field
     *     passed to {@link StandardBeacon.Builder#virtualField} is not listed in
     *     {@link #virtualFields} or differs from the one listed there under its name; or a beacon is shared with itself or with a beacon
     *     that is itself shared
     */
    public BeaconConfig build() {
      Required.nonEmpty(standardBeacons, "standardBeacons");
      Required.value(keyStore, "keyStore");
      Required.value(keySource, "keySource");
      BeaconConfig config = new BeaconConfig(this);
      BeaconReferences.check(config);
      return config;
    }
  }
}
