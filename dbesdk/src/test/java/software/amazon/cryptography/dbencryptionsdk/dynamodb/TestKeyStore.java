// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.keystore.BeaconKeyMaterials;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionResponse;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoRequest;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoResponse;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/** A key store with no AWS calls, for beacon tests: one beacon key for every ID, or a failure. */
public final class TestKeyStore implements KeyStore {

  private final byte[] beaconKey;
  private final MaterialProvidersException beaconKeyFailure;
  private final MaterialProvidersException keyStoreInfoFailure;
  private int beaconKeyReads;

  private TestKeyStore(
    byte[] beaconKey,
    MaterialProvidersException beaconKeyFailure,
    MaterialProvidersException keyStoreInfoFailure
  ) {
    this.beaconKey = beaconKey;
    this.beaconKeyFailure = beaconKeyFailure;
    this.keyStoreInfoFailure = keyStoreInfoFailure;
  }

  /** Returns {@code beaconKey} as the beacon key of every ID. */
  public static TestKeyStore returning(byte[] beaconKey) {
    return new TestKeyStore(beaconKey, null, null);
  }

  /** Throws {@code failure} from every beacon key read. */
  public static TestKeyStore failingBeaconKeyReads(MaterialProvidersException failure) {
    return new TestKeyStore(null, failure, null);
  }

  /** Throws {@code failure} when asked for its logical name. */
  public static TestKeyStore failingKeyStoreInfo(MaterialProvidersException failure) {
    return new TestKeyStore(null, null, failure);
  }

  @Override
  public GetBeaconKeyResponse getBeaconKey(GetBeaconKeyRequest request) {
    beaconKeyReads++;
    if (beaconKeyFailure != null) {
      throw beaconKeyFailure;
    }
    return GetBeaconKeyResponse
      .builder()
      .beaconKeyMaterials(
        BeaconKeyMaterials
          .builder()
          .beaconKeyIdentifier(request.branchKeyId())
          .encryptionContext(EncryptionContext.empty())
          .beaconKey(beaconKey)
          .build()
      )
      .build();
  }

  /** How many times a beacon key was read. */
  public int beaconKeyReads() {
    return beaconKeyReads;
  }

  @Override
  public GetKeyStoreInfoResponse getKeyStoreInfo(GetKeyStoreInfoRequest request) {
    if (keyStoreInfoFailure != null) {
      throw keyStoreInfoFailure;
    }
    return GetKeyStoreInfoResponse
      .builder()
      .keyStoreId("id")
      .keyStoreName("table")
      .logicalKeyStoreName("logical")
      .kmsConfiguration(KmsConfiguration.kmsKeyArn("arn:aws:kms:us-west-2:111122223333:key/k"))
      .build();
  }

  @Override
  public GetActiveBranchKeyResponse getActiveBranchKey(GetActiveBranchKeyRequest request) {
    throw new UnsupportedOperationException();
  }

  @Override
  public GetBranchKeyVersionResponse getBranchKeyVersion(GetBranchKeyVersionRequest request) {
    throw new UnsupportedOperationException();
  }
}
