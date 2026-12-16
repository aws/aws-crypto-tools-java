// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.keyrings;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.internal.KmsDataKeys;
import software.amazon.cryptography.materialproviders.internal.KmsMultiKeyrings;

/**
 * Multi-Region-aware discovery keyrings in several Regions, tried in order; cannot encrypt.
 * Thread-safe.
 *
 * <p>Behaves as a {@link MultiKeyring} without a generator whose children are {@link
 * AwsKmsMrkDiscoveryKeyring}s, one per Region, each with the client the client supplier returned
 * for its Region while building.
 *
 * <p>Specification: <a
 * href="https://github.com/awslabs/aws-encryption-sdk-specification/blob/HEAD/framework/aws-kms/aws-kms-mrk-multi-keyrings.md">AWS
 * KMS MRK multi-keyrings</a>.
 */
public final class AwsKmsMrkDiscoveryMultiKeyring implements Keyring, AutoCloseable {

  private final List<String> regions;
  private final DiscoveryFilter discoveryFilter;
  private final ClientSupplier clientSupplier;
  private final List<String> grantTokens;
  private final KmsMultiKeyrings.Built built;

  private AwsKmsMrkDiscoveryMultiKeyring(Builder builder, List<String> grantTokens) {
    this.regions = KmsMultiKeyrings.copy(builder.regions);
    this.discoveryFilter = builder.discoveryFilter;
    this.clientSupplier = builder.clientSupplier;
    this.grantTokens = grantTokens;
    this.built =
        KmsMultiKeyrings.discovery(
            regions,
            clientSupplier,
            // =
            // spec/framework/aws-kms/aws-kms-mrk-multi-keyrings.md#aws-kms-mrk-discovery-multi-keyring
            // = type=implication
            // # Then a set of [AWS KMS MRK Discovery Keyring](aws-kms-mrk-discovery-
            // # keyring.md) MUST be created for each AWS KMS client by initializing
            // # each keyring with
            // # - The AWS KMS client
            // # - The input discovery filter
            // # - The input AWS KMS grant tokens
            (client, region) ->
                AwsKmsMrkDiscoveryKeyring.builder()
                    .kmsClient(client)
                    .discoveryFilter(discoveryFilter)
                    .grantTokens(grantTokens)
                    .region(region)
                    .build());
  }

  public static Builder builder() {
    return new Builder();
  }

  /** The Regions to decrypt in. At least one. */
  public List<String> regions() {
    return regions;
  }

  /** Limits decryption to KMS keys in these accounts and partition. */
  public Optional<DiscoveryFilter> discoveryFilter() {
    return Optional.ofNullable(discoveryFilter);
  }

  /** Supplies a KMS client per Region; default {@link ClientSupplier#defaultSupplier()}. */
  public Optional<ClientSupplier> clientSupplier() {
    return Optional.ofNullable(clientSupplier);
  }

  /** Grant tokens sent with every KMS call. */
  public List<String> grantTokens() {
    return grantTokens;
  }

  /**
   * Closes the clients of the default client supplier, if this keyring created one; a supplied
   * {@code clientSupplier} is not closed. Optional: it only releases those clients, so a keyring
   * kept for the life of the application needs no close. Do not use the keyring after closing it.
   */
  @Override
  public void close() {
    built.close();
  }

  /** Always throws: discovery keyrings cannot encrypt. */
  @Override
  public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
    return built.keyring.onEncrypt(request);
  }

  @Override
  public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
    return built.keyring.onDecrypt(request);
  }

  /**
   * Not thread-safe. {@link #build()} throws {@link
   * software.amazon.cryptography.materialproviders.exceptions.ValidationException} for invalid
   * settings.
   */
  // = spec/framework/aws-kms/aws-kms-mrk-multi-keyrings.md#aws-kms-mrk-discovery-multi-keyring
  // = type=implication
  // # The caller MUST provide:
  // # - A set of Region strings
  // # - An optional discovery filter that is an AWS partition and a set of
  // #   AWS accounts
  // # - An optional method that can take a region string and return an AWS
  // #   KMS client e.g. a regional client supplier
  // # - An optional list of AWS KMS grant tokens
  public static final class Builder {

    private Collection<String> regions;
    private DiscoveryFilter discoveryFilter;
    private ClientSupplier clientSupplier;
    private Collection<String> grantTokens;

    private Builder() {}

    /** Copied; a null collection is the same as an empty one. */
    public Builder regions(Collection<String> regions) {
      this.regions = regions == null ? null : new ArrayList<>(regions);
      return this;
    }

    /**
     * The same as {@link #regions(Collection)} with these values; a null array is passed on as a
     * null collection.
     */
    public Builder regions(String... regions) {
      return regions(regions == null ? null : Arrays.asList(regions));
    }

    /** Limits decryption to KMS keys in these accounts and partition. */
    public Builder discoveryFilter(DiscoveryFilter discoveryFilter) {
      this.discoveryFilter = discoveryFilter;
      return this;
    }

    /** Supplies a KMS client per Region; default {@link ClientSupplier#defaultSupplier()}. */
    public Builder clientSupplier(ClientSupplier clientSupplier) {
      this.clientSupplier = clientSupplier;
      return this;
    }

    /** Copied; a null collection is the same as an empty one. */
    public Builder grantTokens(Collection<String> grantTokens) {
      this.grantTokens = grantTokens == null ? null : new ArrayList<>(grantTokens);
      return this;
    }

    /**
     * The same as {@link #grantTokens(Collection)} with these values; a null array is passed on as
     * a null collection.
     */
    public Builder grantTokens(String... grantTokens) {
      return grantTokens(grantTokens == null ? null : Arrays.asList(grantTokens));
    }

    /** Gets each Region's client from the client supplier. */
    public AwsKmsMrkDiscoveryMultiKeyring build() {
      return new AwsKmsMrkDiscoveryMultiKeyring(this, KmsDataKeys.grantTokens(grantTokens));
    }
  }
}
