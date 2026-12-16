// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.oldapi.materialproviders;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import software.amazon.cryptography.materialproviders.SecretBytes;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.cmm.RequiredEncryptionContextCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
import software.amazon.cryptography.materialproviders.internal.cache.CacheClock;
import software.amazon.cryptography.materialproviders.internal.cache.CacheEngine;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsDiscoveryKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsDiscoveryMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsEcdhKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkDiscoveryKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkDiscoveryMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsRsaKeyring;
import software.amazon.cryptography.materialproviders.keyrings.EcdhCurveSpec;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawEcdhKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawRsaKeyring;
import software.amazon.cryptography.oldapi.materialproviders.internal.AlgorithmSuite;
import software.amazon.cryptography.oldapi.materialproviders.internal.Boundary;
import software.amazon.cryptography.oldapi.materialproviders.internal.Buffers;
import software.amazon.cryptography.oldapi.materialproviders.internal.CacheAdapter;
import software.amazon.cryptography.oldapi.materialproviders.internal.CommitmentPolicies;
import software.amazon.cryptography.oldapi.materialproviders.internal.CustomBranchKeyIdSupplier;
import software.amazon.cryptography.oldapi.materialproviders.internal.CustomClientSupplier;
import software.amazon.cryptography.oldapi.materialproviders.internal.CustomCmm;
import software.amazon.cryptography.oldapi.materialproviders.internal.CustomKeyring;
import software.amazon.cryptography.oldapi.materialproviders.internal.Errors;
import software.amazon.cryptography.oldapi.materialproviders.internal.Materials;
import software.amazon.cryptography.oldapi.materialproviders.internal.NativeCache;
import software.amazon.cryptography.oldapi.materialproviders.internal.NativeCmm;
import software.amazon.cryptography.oldapi.materialproviders.internal.NativeKeyring;
import software.amazon.cryptography.oldapi.materialproviders.internal.SharedCaches;
import software.amazon.cryptography.oldapi.materialproviders.model.AlgorithmSuiteInfo;
import software.amazon.cryptography.oldapi.materialproviders.model.AwsCryptographicMaterialProvidersException;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsDiscoveryKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsDiscoveryMultiKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsEcdhKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsHierarchicalKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsMrkDiscoveryKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsMrkDiscoveryMultiKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsMrkKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsMrkMultiKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsMultiKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateAwsKmsRsaKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateCryptographicMaterialsCacheInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateDefaultClientSupplierInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateDefaultCryptographicMaterialsManagerInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateMultiKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateRawAesKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateRawEcdhKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateRawRsaKeyringInput;
import software.amazon.cryptography.oldapi.materialproviders.model.CreateRequiredEncryptionContextCMMInput;
import software.amazon.cryptography.oldapi.materialproviders.model.DecryptionMaterials;
import software.amazon.cryptography.oldapi.materialproviders.model.DiscoveryFilter;
import software.amazon.cryptography.oldapi.materialproviders.model.EncryptionMaterials;
import software.amazon.cryptography.oldapi.materialproviders.model.InitializeDecryptionMaterialsInput;
import software.amazon.cryptography.oldapi.materialproviders.model.InitializeEncryptionMaterialsInput;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidAlgorithmSuiteInfo;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidAlgorithmSuiteInfoOnDecrypt;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidAlgorithmSuiteInfoOnEncrypt;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidDecryptionMaterials;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidDecryptionMaterialsTransition;
import software.amazon.cryptography.oldapi.materialproviders.model.InvalidEncryptionMaterialsTransition;
import software.amazon.cryptography.oldapi.materialproviders.model.KmsEcdhStaticConfigurations;
import software.amazon.cryptography.oldapi.materialproviders.model.KmsPrivateKeyToStaticPublicKeyInput;
import software.amazon.cryptography.oldapi.materialproviders.model.MaterialProvidersConfig;
import software.amazon.cryptography.oldapi.materialproviders.model.RawEcdhStaticConfigurations;
import software.amazon.cryptography.oldapi.materialproviders.model.ValidDecryptionMaterialsTransitionInput;
import software.amazon.cryptography.oldapi.materialproviders.model.ValidEncryptionMaterialsTransitionInput;
import software.amazon.cryptography.oldapi.materialproviders.model.ValidateCommitmentPolicyOnDecryptInput;
import software.amazon.cryptography.oldapi.materialproviders.model.ValidateCommitmentPolicyOnEncryptInput;

public class MaterialProviders {

  // MaterialProvidersConfig has no fields; the builder only requires that one is passed.
  protected MaterialProviders(BuilderImpl builder) {}

  public static Builder builder() {
    return new BuilderImpl();
  }

  /**
   * Returns the algorithm suite with the given 2-byte id.
   *
   * @param input the id; bytes {@code [0, limit)} are read, regardless of position
   * @throws
   *     software.amazon.cryptography.oldapi.materialproviders.model.AwsCryptographicMaterialProvidersException
   *     if no supported suite has that id
   */
  public AlgorithmSuiteInfo GetAlgorithmSuiteInfo(ByteBuffer input) {
    return AlgorithmSuite.ofBinaryId(Buffers.toArray(input)).info();
  }

  /**
   * Checks that {@code input} is exactly the description of a supported algorithm suite.
   *
   * @throws InvalidAlgorithmSuiteInfo if any field differs from the suite its id names
   */
  public void ValidAlgorithmSuiteInfo(AlgorithmSuiteInfo input) {
    if (!AlgorithmSuite.isValid(input)) {
      throw InvalidAlgorithmSuiteInfo.builder().message("Invalid AlgorithmSuiteInfo").build();
    }
  }

  /**
   * Checks that the commitment policy allows encrypting with the algorithm suite.
   *
   * @throws InvalidAlgorithmSuiteInfoOnEncrypt if it does not
   */
  public void ValidateCommitmentPolicyOnEncrypt(ValidateCommitmentPolicyOnEncryptInput input) {
    CommitmentPolicies.validateOnEncrypt(input.algorithm(), input.commitmentPolicy());
  }

  /**
   * Checks that the commitment policy allows decrypting with the algorithm suite.
   *
   * @throws InvalidAlgorithmSuiteInfoOnDecrypt if it does not
   */
  public void ValidateCommitmentPolicyOnDecrypt(ValidateCommitmentPolicyOnDecryptInput input) {
    CommitmentPolicies.validateOnDecrypt(input.algorithm(), input.commitmentPolicy());
  }

  /**
   * Starts encryption materials for a suite: no data key yet, and the verification key, for a
   * signing suite, added to the encryption context under {@code aws-crypto-public-key}.
   */
  public EncryptionMaterials InitializeEncryptionMaterials(
      InitializeEncryptionMaterialsInput input) {
    return Materials.initializeEncryptionMaterials(input);
  }

  /**
   * Starts decryption materials for a suite: no data key yet, and the verification key, for a
   * signing suite, decoded from the encryption context.
   */
  public DecryptionMaterials InitializeDecryptionMaterials(
      InitializeDecryptionMaterialsInput input) {
    return Materials.initializeDecryptionMaterials(input);
  }

  /**
   * Checks that {@code stop} can follow {@code start}: both valid, nothing changed or removed, a
   * plaintext data key present, and encrypted data keys only added.
   *
   * @throws InvalidEncryptionMaterialsTransition if not
   */
  public void ValidEncryptionMaterialsTransition(ValidEncryptionMaterialsTransitionInput input) {
    if (!Materials.validEncryptionMaterialsTransition(input.start(), input.stop())) {
      throw InvalidEncryptionMaterialsTransition.builder()
          .message("Invalid Encryption Materials Transition")
          .build();
    }
  }

  /**
   * Checks that {@code stop} is {@code start} with its plaintext data key added.
   *
   * @throws InvalidDecryptionMaterialsTransition if not
   */
  public void ValidDecryptionMaterialsTransition(ValidDecryptionMaterialsTransitionInput input) {
    if (!Materials.validDecryptionMaterialsTransition(input.start(), input.stop())) {
      throw InvalidDecryptionMaterialsTransition.builder()
          .message("Invalid Decryption Materials Transition")
          .build();
    }
  }

  /**
   * Checks that the materials are valid and ready to encrypt: a plaintext data key and at least one
   * encrypted data key.
   *
   * @throws InvalidDecryptionMaterials if not
   */
  public void EncryptionMaterialsHasPlaintextDataKey(EncryptionMaterials input) {
    if (!Materials.encryptionMaterialsHasPlaintextDataKey(input)) {
      throw InvalidDecryptionMaterials.builder().message("Invalid Encryption Materials").build();
    }
  }

  /**
   * Checks that the materials are valid and hold a plaintext data key.
   *
   * @throws InvalidDecryptionMaterials if not
   */
  public void DecryptionMaterialsWithPlaintextDataKey(DecryptionMaterials input) {
    if (!Materials.decryptionMaterialsWithPlaintextDataKey(input)) {
      throw InvalidDecryptionMaterials.builder().message("Invalid Decryption Materials").build();
    }
  }

  public IKeyring CreateRawAesKeyring(CreateRawAesKeyringInput input) {
    try {
      return new NativeKeyring(
          RawAesKeyring.builder()
              .keyNamespace(input.keyNamespace())
              .keyName(input.keyName())
              .wrappingKey(SecretBytes.copyOf(Buffers.toArray(input.wrappingKey())))
              .wrappingAlg(
                  software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg.valueOf(
                      input.wrappingAlg().name()))
              .build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  public IKeyring CreateRawRsaKeyring(CreateRawRsaKeyringInput input) {
    try {
      return new NativeKeyring(
          RawRsaKeyring.builder()
              .keyNamespace(input.keyNamespace())
              .keyName(input.keyName())
              .paddingScheme(
                  software.amazon.cryptography.materialproviders.keyrings.PaddingScheme.valueOf(
                      input.paddingScheme().name()))
              .publicKey(input.publicKey() == null ? null : Buffers.toArray(input.publicKey()))
              .privateKey(
                  input.privateKey() == null
                      ? null
                      : SecretBytes.copyOf(Buffers.toArray(input.privateKey())))
              .build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  public IKeyring CreateRawEcdhKeyring(CreateRawEcdhKeyringInput input) {
    try {
      return new NativeKeyring(
          RawEcdhKeyring.builder()
              .keyAgreementScheme(ecdhScheme(input.KeyAgreementScheme()))
              .curveSpec(EcdhCurveSpec.valueOf(input.curveSpec().name()))
              .build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  private static software.amazon.cryptography.materialproviders.keyrings.RawEcdhKeyAgreementScheme
      ecdhScheme(RawEcdhStaticConfigurations scheme) {
    if (scheme.RawPrivateKeyToStaticPublicKey() != null) {
      return software.amazon.cryptography.materialproviders.keyrings.RawEcdhKeyAgreementScheme
          .rawPrivateKeyToStaticPublicKey()
          .senderStaticPrivateKey(
              SecretBytes.copyOf(
                  Buffers.toArray(
                      scheme.RawPrivateKeyToStaticPublicKey().senderStaticPrivateKey())))
          .recipientPublicKey(
              Buffers.toArray(scheme.RawPrivateKeyToStaticPublicKey().recipientPublicKey()))
          .build();
    }
    if (scheme.EphemeralPrivateKeyToStaticPublicKey() != null) {
      return software.amazon.cryptography.materialproviders.keyrings.RawEcdhKeyAgreementScheme
          .ephemeralPrivateKeyToStaticPublicKey()
          .recipientPublicKey(
              Buffers.toArray(scheme.EphemeralPrivateKeyToStaticPublicKey().recipientPublicKey()))
          .build();
    }
    return software.amazon.cryptography.materialproviders.keyrings.RawEcdhKeyAgreementScheme
        .publicKeyDiscovery()
        .recipientStaticPrivateKey(
            SecretBytes.copyOf(
                Buffers.toArray(scheme.PublicKeyDiscovery().recipientStaticPrivateKey())))
        .build();
  }

  /**
   * A hierarchical keyring on the native key store behind {@code keyStore}. A {@code Shared} cache
   * from {@link #CreateCryptographicMaterialsCache} keeps its entries; see {@link SharedCaches}.
   */
  public IKeyring CreateAwsKmsHierarchicalKeyring(CreateAwsKmsHierarchicalKeyringInput input) {
    try {
      AwsKmsHierarchicalKeyring.Builder builder =
          AwsKmsHierarchicalKeyring.builder()
              .keyStore(input.keyStore().impl())
              .ttl(Duration.ofSeconds(input.ttlSeconds()))
              .branchKeyId(input.branchKeyId())
              .branchKeyIdSupplier(
                  input.branchKeyIdSupplier() == null
                      ? null
                      : CustomBranchKeyIdSupplier.of(input.branchKeyIdSupplier()))
              .partitionId(input.partitionId());
      if (input.cache() != null) {
        builder.cache(CacheAdapter.cache(input.cache(), SharedCaches::toNative));
      }
      return new NativeKeyring(builder.build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  public IKeyring CreateMultiKeyring(CreateMultiKeyringInput input) {
    List<software.amazon.cryptography.materialproviders.Keyring> children = new ArrayList<>();
    for (IKeyring child : input.childKeyrings()) {
      children.add(CustomKeyring.of(child));
    }
    try {
      return new NativeKeyring(
          MultiKeyring.builder()
              .generator(input.generator() == null ? null : CustomKeyring.of(input.generator()))
              .childKeyrings(children)
              .build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  public ICryptographicMaterialsManager CreateDefaultCryptographicMaterialsManager(
      CreateDefaultCryptographicMaterialsManagerInput input) {
    return new NativeCmm(
        DefaultCryptographicMaterialsManager.create(CustomKeyring.of(input.keyring())));
  }

  public ICryptographicMaterialsManager CreateRequiredEncryptionContextCMM(
      CreateRequiredEncryptionContextCMMInput input) {
    Boundary.utf8List(input.requiredEncryptionContextKeys());
    try {
      if (input.keyring() != null) {
        throw new ValidationException(
            "CreateRequiredEncryptionContextCMM currently only supports cmm.");
      }
      return new NativeCmm(
          RequiredEncryptionContextCryptographicMaterialsManager.builder()
              .underlyingCmm(
                  input.underlyingCMM() == null ? null : CustomCmm.of(input.underlyingCMM()))
              .requiredEncryptionContextKeys(input.requiredEncryptionContextKeys())
              .build());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  public IKeyring CreateAwsKmsKeyring(CreateAwsKmsKeyringInput input) {
    return create(
        () ->
            AwsKmsKeyring.builder()
                .kmsKeyId(input.kmsKeyId())
                .kmsClient(input.kmsClient())
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsMrkKeyring(CreateAwsKmsMrkKeyringInput input) {
    return create(
        () ->
            AwsKmsMrkKeyring.builder()
                .kmsKeyId(input.kmsKeyId())
                .kmsClient(input.kmsClient())
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsDiscoveryKeyring(CreateAwsKmsDiscoveryKeyringInput input) {
    return create(
        () ->
            AwsKmsDiscoveryKeyring.builder()
                .kmsClient(input.kmsClient())
                .discoveryFilter(discoveryFilter(input.discoveryFilter()))
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsMrkDiscoveryKeyring(CreateAwsKmsMrkDiscoveryKeyringInput input) {
    return create(
        () ->
            AwsKmsMrkDiscoveryKeyring.builder()
                .kmsClient(input.kmsClient())
                .discoveryFilter(discoveryFilter(input.discoveryFilter()))
                .grantTokens(input.grantTokens())
                .region(input.region())
                .build());
  }

  public IKeyring CreateAwsKmsMultiKeyring(CreateAwsKmsMultiKeyringInput input) {
    return create(
        () ->
            AwsKmsMultiKeyring.builder()
                .generator(input.generator())
                .kmsKeyIds(input.kmsKeyIds())
                .clientSupplier(clientSupplier(input.clientSupplier()))
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsMrkMultiKeyring(CreateAwsKmsMrkMultiKeyringInput input) {
    return create(
        () ->
            AwsKmsMrkMultiKeyring.builder()
                .generator(input.generator())
                .kmsKeyIds(input.kmsKeyIds())
                .clientSupplier(clientSupplier(input.clientSupplier()))
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsDiscoveryMultiKeyring(CreateAwsKmsDiscoveryMultiKeyringInput input) {
    return create(
        () ->
            AwsKmsDiscoveryMultiKeyring.builder()
                .regions(input.regions())
                .discoveryFilter(discoveryFilter(input.discoveryFilter()))
                .clientSupplier(clientSupplier(input.clientSupplier()))
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsMrkDiscoveryMultiKeyring(
      CreateAwsKmsMrkDiscoveryMultiKeyringInput input) {
    return create(
        () ->
            AwsKmsMrkDiscoveryMultiKeyring.builder()
                .regions(input.regions())
                .discoveryFilter(discoveryFilter(input.discoveryFilter()))
                .clientSupplier(clientSupplier(input.clientSupplier()))
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsRsaKeyring(CreateAwsKmsRsaKeyringInput input) {
    Boundary.kmsEncryptionAlgorithm(input.encryptionAlgorithm());
    return create(
        () ->
            AwsKmsRsaKeyring.builder()
                .publicKey(input.publicKey() == null ? null : Buffers.toArray(input.publicKey()))
                .kmsKeyId(input.kmsKeyId())
                .encryptionAlgorithm(input.encryptionAlgorithm())
                .kmsClient(input.kmsClient())
                .grantTokens(input.grantTokens())
                .build());
  }

  public IKeyring CreateAwsKmsEcdhKeyring(CreateAwsKmsEcdhKeyringInput input) {
    return create(
        () ->
            AwsKmsEcdhKeyring.builder()
                .keyAgreementScheme(kmsEcdhScheme(input.KeyAgreementScheme()))
                .curveSpec(EcdhCurveSpec.valueOf(input.curveSpec().name()))
                .kmsClient(input.kmsClient())
                .grantTokens(input.grantTokens())
                .build());
  }

  private static software.amazon.cryptography.materialproviders.keyrings.KmsEcdhKeyAgreementScheme
      kmsEcdhScheme(KmsEcdhStaticConfigurations scheme) {
    if (scheme.KmsPublicKeyDiscovery() != null) {
      return software.amazon.cryptography.materialproviders.keyrings.KmsEcdhKeyAgreementScheme
          .kmsPublicKeyDiscovery()
          .recipientKmsIdentifier(scheme.KmsPublicKeyDiscovery().recipientKmsIdentifier())
          .build();
    }
    KmsPrivateKeyToStaticPublicKeyInput config = scheme.KmsPrivateKeyToStaticPublicKey();
    return software.amazon.cryptography.materialproviders.keyrings.KmsEcdhKeyAgreementScheme
        .kmsPrivateKeyToStaticPublicKey()
        .senderKmsIdentifier(config.senderKmsIdentifier())
        .senderPublicKey(
            config.senderPublicKey() == null ? null : Buffers.toArray(config.senderPublicKey()))
        .recipientPublicKey(Buffers.toArray(config.recipientPublicKey()))
        .build();
  }

  public IClientSupplier CreateDefaultClientSupplier(CreateDefaultClientSupplierInput input) {
    return CustomClientSupplier.toOld(
        software.amazon.cryptography.materialproviders.keyrings.ClientSupplier.defaultSupplier());
  }

  private static IKeyring create(
      Supplier<software.amazon.cryptography.materialproviders.Keyring> build) {
    try {
      return new NativeKeyring(build.get());
    } catch (RuntimeException e) {
      throw Errors.toOld(e);
    }
  }

  /**
   * A built-in cache: Default (storm tracking, timed in milliseconds), No, SingleThreaded,
   * MultiThreaded, or StormTracking (timed in seconds unless timeUnits says otherwise).
   *
   * @throws AwsCryptographicMaterialProvidersException for inconsistent storm-tracking settings, or
   *     a Shared cache
   */
  public ICryptographicMaterialsCache CreateCryptographicMaterialsCache(
      CreateCryptographicMaterialsCacheInput input) {
    return CryptographicMaterialsCache.wrap(new NativeCache(cacheEngine(input, CacheClock.SYSTEM)));
  }

  /** The engine behind {@link #CreateCryptographicMaterialsCache}, on a given clock. */
  static CacheEngine<NativeCache.Entry> cacheEngine(
      CreateCryptographicMaterialsCacheInput input, CacheClock clock) {
    try {
      return CacheAdapter.engine(input.cache(), clock);
    } catch (ValidationException e) {
      throw AwsCryptographicMaterialProvidersException.builder().message(Errors.message(e)).build();
    }
  }

  private static software.amazon.cryptography.materialproviders.keyrings.DiscoveryFilter
      discoveryFilter(DiscoveryFilter filter) {
    return filter == null
        ? null
        : software.amazon.cryptography.materialproviders.keyrings.DiscoveryFilter.of(
            filter.accountIds(), filter.partition());
  }

  private static software.amazon.cryptography.materialproviders.keyrings.ClientSupplier
      clientSupplier(IClientSupplier supplier) {
    return supplier == null ? null : CustomClientSupplier.of(supplier);
  }

  public interface Builder {
    Builder MaterialProvidersConfig(MaterialProvidersConfig materialProvidersConfig);

    MaterialProvidersConfig MaterialProvidersConfig();

    MaterialProviders build();
  }

  static class BuilderImpl implements Builder {

    protected MaterialProvidersConfig materialProvidersConfig;

    protected BuilderImpl() {}

    @Override
    public Builder MaterialProvidersConfig(MaterialProvidersConfig materialProvidersConfig) {
      this.materialProvidersConfig = materialProvidersConfig;
      return this;
    }

    @Override
    public MaterialProvidersConfig MaterialProvidersConfig() {
      return this.materialProvidersConfig;
    }

    @Override
    public MaterialProviders build() {
      if (Objects.isNull(this.MaterialProvidersConfig())) {
        throw new IllegalArgumentException(
            "Missing value for required field `MaterialProvidersConfig`");
      }
      return new MaterialProviders(this);
    }
  }
}
