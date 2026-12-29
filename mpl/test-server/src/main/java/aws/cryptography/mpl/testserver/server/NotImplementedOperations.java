// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.mpl.testserver.server;

import aws.cryptography.mpl.testserver.server.model.CreateAwsKmsHierarchicalKeyringInput;
import aws.cryptography.mpl.testserver.server.model.CreateAwsKmsHierarchicalKeyringOutput;
import aws.cryptography.mpl.testserver.server.model.CreateCryptographicMaterialsCacheInput;
import aws.cryptography.mpl.testserver.server.model.CreateCryptographicMaterialsCacheOutput;
import aws.cryptography.mpl.testserver.server.model.CreateDefaultCmmInput;
import aws.cryptography.mpl.testserver.server.model.CreateDefaultCmmOutput;
import aws.cryptography.mpl.testserver.server.model.CreateKeyStoreClientInput;
import aws.cryptography.mpl.testserver.server.model.CreateKeyStoreClientOutput;
import aws.cryptography.mpl.testserver.server.model.CreateRawAesKeyringInput;
import aws.cryptography.mpl.testserver.server.model.CreateRawAesKeyringOutput;
import aws.cryptography.mpl.testserver.server.model.CreateStaticKeyringInput;
import aws.cryptography.mpl.testserver.server.model.CreateStaticKeyringOutput;
import aws.cryptography.mpl.testserver.server.model.DecryptMaterialsInput;
import aws.cryptography.mpl.testserver.server.model.DecryptMaterialsOutput;
import aws.cryptography.mpl.testserver.server.model.GenericServerError;
import aws.cryptography.mpl.testserver.server.model.GetEncryptionMaterialsInput;
import aws.cryptography.mpl.testserver.server.model.GetEncryptionMaterialsOutput;
import aws.cryptography.mpl.testserver.server.model.InitializeDecryptionMaterialsInput;
import aws.cryptography.mpl.testserver.server.model.InitializeDecryptionMaterialsOutput;
import aws.cryptography.mpl.testserver.server.model.InitializeEncryptionMaterialsInput;
import aws.cryptography.mpl.testserver.server.model.InitializeEncryptionMaterialsOutput;
import aws.cryptography.mpl.testserver.server.model.OnDecryptInput;
import aws.cryptography.mpl.testserver.server.model.OnDecryptOutput;
import aws.cryptography.mpl.testserver.server.model.OnEncryptInput;
import aws.cryptography.mpl.testserver.server.model.OnEncryptOutput;
import aws.cryptography.mpl.testserver.server.service.CreateAwsKmsHierarchicalKeyringOperation;
import aws.cryptography.mpl.testserver.server.service.CreateCryptographicMaterialsCacheOperation;
import aws.cryptography.mpl.testserver.server.service.CreateDefaultCmmOperation;
import aws.cryptography.mpl.testserver.server.service.CreateKeyStoreClientOperation;
import aws.cryptography.mpl.testserver.server.service.CreateRawAesKeyringOperation;
import aws.cryptography.mpl.testserver.server.service.CreateStaticKeyringOperation;
import aws.cryptography.mpl.testserver.server.service.DecryptMaterialsOperation;
import aws.cryptography.mpl.testserver.server.service.GetEncryptionMaterialsOperation;
import aws.cryptography.mpl.testserver.server.service.InitializeDecryptionMaterialsOperation;
import aws.cryptography.mpl.testserver.server.service.InitializeEncryptionMaterialsOperation;
import aws.cryptography.mpl.testserver.server.service.OnDecryptOperation;
import aws.cryptography.mpl.testserver.server.service.OnEncryptOperation;
import software.amazon.smithy.java.server.RequestContext;

/** Answers every operation with GenericServerError until the native Java MPL serves it. */
final class NotImplementedOperations
    implements CreateAwsKmsHierarchicalKeyringOperation,
        CreateCryptographicMaterialsCacheOperation,
        CreateDefaultCmmOperation,
        CreateKeyStoreClientOperation,
        CreateRawAesKeyringOperation,
        CreateStaticKeyringOperation,
        DecryptMaterialsOperation,
        GetEncryptionMaterialsOperation,
        InitializeDecryptionMaterialsOperation,
        InitializeEncryptionMaterialsOperation,
        OnDecryptOperation,
        OnEncryptOperation {

  @Override
  public CreateAwsKmsHierarchicalKeyringOutput createAwsKmsHierarchicalKeyring(CreateAwsKmsHierarchicalKeyringInput input, RequestContext context) {
    throw notImplemented("CreateAwsKmsHierarchicalKeyring");
  }

  @Override
  public CreateCryptographicMaterialsCacheOutput createCryptographicMaterialsCache(CreateCryptographicMaterialsCacheInput input, RequestContext context) {
    throw notImplemented("CreateCryptographicMaterialsCache");
  }

  @Override
  public CreateDefaultCmmOutput createDefaultCmm(CreateDefaultCmmInput input, RequestContext context) {
    throw notImplemented("CreateDefaultCmm");
  }

  @Override
  public CreateKeyStoreClientOutput createKeyStoreClient(CreateKeyStoreClientInput input, RequestContext context) {
    throw notImplemented("CreateKeyStoreClient");
  }

  @Override
  public CreateRawAesKeyringOutput createRawAesKeyring(CreateRawAesKeyringInput input, RequestContext context) {
    throw notImplemented("CreateRawAesKeyring");
  }

  @Override
  public CreateStaticKeyringOutput createStaticKeyring(CreateStaticKeyringInput input, RequestContext context) {
    throw notImplemented("CreateStaticKeyring");
  }

  @Override
  public DecryptMaterialsOutput decryptMaterials(DecryptMaterialsInput input, RequestContext context) {
    throw notImplemented("DecryptMaterials");
  }

  @Override
  public GetEncryptionMaterialsOutput getEncryptionMaterials(GetEncryptionMaterialsInput input, RequestContext context) {
    throw notImplemented("GetEncryptionMaterials");
  }

  @Override
  public InitializeDecryptionMaterialsOutput initializeDecryptionMaterials(InitializeDecryptionMaterialsInput input, RequestContext context) {
    throw notImplemented("InitializeDecryptionMaterials");
  }

  @Override
  public InitializeEncryptionMaterialsOutput initializeEncryptionMaterials(InitializeEncryptionMaterialsInput input, RequestContext context) {
    throw notImplemented("InitializeEncryptionMaterials");
  }

  @Override
  public OnDecryptOutput onDecrypt(OnDecryptInput input, RequestContext context) {
    throw notImplemented("OnDecrypt");
  }

  @Override
  public OnEncryptOutput onEncrypt(OnEncryptInput input, RequestContext context) {
    throw notImplemented("OnEncrypt");
  }

  private static GenericServerError notImplemented(String operation) {
    return GenericServerError.builder()
        .message(operation + " is not implemented by the native Java MPL test server")
        .build();
  }
}
