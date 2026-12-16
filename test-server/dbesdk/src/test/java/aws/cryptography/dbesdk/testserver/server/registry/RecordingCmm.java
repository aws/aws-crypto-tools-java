// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.registry;

import java.util.ArrayList;
import java.util.List;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;

/**
 * Records every request a seam sends to its CMM, then delegates. A native round trip
 * passes even when a seam drops the same context on both legs, so the seam tests
 * assert the context the CMM was asked for instead.
 */
final class RecordingCmm implements CryptographicMaterialsManager {

  final List<GetEncryptionMaterialsRequest> encryptRequests = new ArrayList<>();
  final List<DecryptMaterialsRequest> decryptRequests = new ArrayList<>();
  private final CryptographicMaterialsManager delegate;

  RecordingCmm(CryptographicMaterialsManager delegate) {
    this.delegate = delegate;
  }

  @Override
  public GetEncryptionMaterialsResponse getEncryptionMaterials(GetEncryptionMaterialsRequest request) {
    encryptRequests.add(request);
    return delegate.getEncryptionMaterials(request);
  }

  @Override
  public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
    decryptRequests.add(request);
    return delegate.decryptMaterials(request);
  }
}
