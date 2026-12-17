// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal.mpl;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.DbeCommitmentPolicy;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.SecretBytes;
import software.amazon.cryptography.materialproviders.cmm.RequiredEncryptionContextCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.StructuredEncryptionClient;
import software.amazon.cryptography.structuredencryption.V2EncryptionContext;
import software.amazon.cryptography.structuredencryption.exceptions.AccessDeniedException;
import software.amazon.cryptography.structuredencryption.exceptions.CustomComponentException;
import software.amazon.cryptography.structuredencryption.exceptions.EncryptionContextMismatchException;
import software.amazon.cryptography.structuredencryption.exceptions.InternalException;
import software.amazon.cryptography.structuredencryption.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.structuredencryption.exceptions.NoResponseException;
import software.amazon.cryptography.structuredencryption.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.structuredencryption.exceptions.SecurityProviderException;
import software.amazon.cryptography.structuredencryption.exceptions.ServiceException;
import software.amazon.cryptography.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.structuredencryption.exceptions.ThrottlingException;
import software.amazon.cryptography.structuredencryption.exceptions.ValidationException;
import software.amazon.cryptography.structuredencryption.exceptions.VerificationFailedException;
import software.amazon.cryptography.structuredencryption.internal.AlgorithmSuite;
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.structuredencryption.wire.Header;
import software.amazon.cryptography.structuredencryption.wire.PartialHeader;

/**
 * Resolves the {@link EncryptionMaterials}/{@link DecryptionMaterials} the StructuredEncryption
 * pipeline consumes from a Material Providers CMM, as Dafny's StructuredEncryption does on encrypt
 * and decrypt. It holds the caller's CMM and makes every {@code GetEncryptionMaterials}/{@code
 * DecryptMaterials} call, wrapping it in a Required Encryption Context CMM when there is a context
 * to bind, then converts the MPL records.
 *
 * <p>Callers differ only in the {@code baseContext} they pass. A direct StructuredEncryption caller
 * passes an empty map (its whole context is the version-2 SIGN_AND_INCLUDE contribution), while the
 * DB-ESDK item encryptor passes its item base context (table/key names, plus encoded key values for
 * version 1). Either way, the base context is merged with the record's version-2 contribution and
 * every key of the union is marked required — so a Required-Encryption-Context CMM keeps them out
 * of the stored header but binds them in the signature. Decrypt reproduces the same union for a
 * version-2 header and the base context alone for a version-1 header.
 */
public final class CmmMaterialResolver {

  private final CryptographicMaterialsManager cmm;

  public CmmMaterialResolver(CryptographicMaterialsManager cmm) {
    this.cmm = cmm;
  }

  public EncryptionMaterials forEncrypt(
      List<CryptoItem> items, Map<String, byte[]> baseContext, DbeAlgorithmSuite algorithmSuite) {
    int encryptedTerminalCount = 0;
    long encryptedValuesSize = 0;
    for (CryptoItem item : items) {
      if (item.action() == CryptoAction.ENCRYPT_AND_SIGN) {
        encryptedTerminalCount++;
        encryptedValuesSize += item.data().value().length;
      }
    }

    Map<String, byte[]> context = merge(baseContext, V2EncryptionContext.build(items));
    long maxPlaintextLength = 2L * encryptedTerminalCount + encryptedValuesSize;

    GetEncryptionMaterialsRequest.Builder request =
        GetEncryptionMaterialsRequest.builder()
            .encryptionContext(toStringContext(context))
            .commitmentPolicy(DbeCommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT)
            .maxPlaintextLength(maxPlaintextLength);
    if (algorithmSuite != null) {
      request.algorithmSuite(algorithmSuite);
    }

    software.amazon.cryptography.materialproviders.EncryptionMaterials mpl;
    try {
      CryptographicMaterialsManager effectiveCmm =
          context.isEmpty() ? cmm : requiredEncryptionContextCmm(context.keySet());
      mpl = effectiveCmm.getEncryptionMaterials(request.build()).encryptionMaterials();
    } catch (MaterialProvidersException e) {
      throw sameKind(e);
    }

    // The caller owns the MPL materials (CryptographicMaterialsManager); the keys are
    // copied out below, so the MPL copies are destroyed rather than left to the GC.
    try {
      AlgorithmSuite suite = nativeSuite(mpl.algorithmSuite());
      List<EncryptedDataKey> encryptedDataKeys = new ArrayList<>(mpl.encryptedDataKeys().size());
      for (software.amazon.cryptography.materialproviders.EncryptedDataKey encryptedDataKey :
          mpl.encryptedDataKeys()) {
        encryptedDataKeys.add(
            new EncryptedDataKey(
                encryptedDataKey.keyProviderIdUtf8(),
                encryptedDataKey.keyProviderInfo(),
                encryptedDataKey.ciphertext()));
      }
      List<byte[]> symmetricSigningKeys = new ArrayList<>(mpl.symmetricSigningKeys().size());
      for (SecretBytes key : mpl.symmetricSigningKeys()) {
        symmetricSigningKeys.add(key.toByteArray());
      }
      Map<String, byte[]> materialsContext = toByteContext(mpl.encryptionContext());
      Supplier<PrivateKey> signingKey =
          suite != null && suite.hasEcdsaSignature() ? signingKey(mpl) : null;

      // StructuredEncryption checks the data key and the suite, in Dafny's order.
      return new EncryptionMaterials(
          mpl.plaintextDataKey().map(SecretBytes::toByteArray).orElse(null),
          suite,
          encryptedDataKeys,
          materialsContext,
          Collections.unmodifiableSet(new HashSet<>(mpl.requiredEncryptionContextKeys())),
          symmetricSigningKeys,
          signingKey);
    } finally {
      mpl.destroy();
    }
  }

  public DecryptionMaterials forDecrypt(
      String namespace,
      List<AuthItem> authItems,
      byte[] headerBytes,
      Map<String, byte[]> baseContext) {
    PartialHeader header = Header.deserialize(headerBytes);

    // For a version-2 header, rebuild the version-2 contribution from the record's plaintext
    // SIGN_AND_INCLUDE fields and union it with the caller's base context; this is the
    // encryption context that was bound at encrypt time and must be reproduced to verify.
    // A version-1 header uses the caller's context alone, as Dafny does, even if its legend
    // marks a field SIGN_AND_INCLUDE. Resolving the actions still runs first, because it
    // validates the namespace and the record in Dafny's order.
    List<CryptoItem> resolved =
        StructuredEncryptionClient.resolveAuthActions(namespace, authItems, headerBytes);
    Map<String, byte[]> reproduced =
        header.version() == 2
            ? merge(baseContext, V2EncryptionContext.build(resolved))
            : baseContext;

    List<software.amazon.cryptography.materialproviders.EncryptedDataKey> encryptedDataKeys =
        new ArrayList<>(header.dataKeys().size());
    for (EncryptedDataKey encryptedDataKey : header.dataKeys()) {
      encryptedDataKeys.add(
          software.amazon.cryptography.materialproviders.EncryptedDataKey.builder()
              .keyProviderIdUtf8(encryptedDataKey.keyProviderId())
              .keyProviderInfo(encryptedDataKey.keyProviderInfo())
              .ciphertext(encryptedDataKey.ciphertext())
              .build());
    }

    DecryptMaterialsRequest request =
        DecryptMaterialsRequest.builder()
            .algorithmSuite(suiteForFlavor(header.flavor()))
            .commitmentPolicy(DbeCommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT)
            .encryptedDataKeys(encryptedDataKeys)
            .encryptionContext(toStringContext(header.encryptionContext()))
            .reproducedEncryptionContext(toStringContext(reproduced))
            .build();
    software.amazon.cryptography.materialproviders.DecryptionMaterials mpl;
    try {
      CryptographicMaterialsManager effectiveCmm =
          reproduced.isEmpty() ? cmm : requiredEncryptionContextCmm(reproduced.keySet());
      mpl = effectiveCmm.decryptMaterials(request).decryptionMaterials();
    } catch (MaterialProvidersException e) {
      throw sameKind(e);
    }

    try {
      AlgorithmSuite suite = nativeSuite(mpl.algorithmSuite());
      Map<String, byte[]> materialsContext = toByteContext(mpl.encryptionContext());
      Supplier<PublicKey> verificationKey =
          suite != null && suite.hasEcdsaSignature() ? verificationKey(mpl) : null;

      // StructuredEncryption checks the encryption context, the data key and the suite, in
      // Dafny's order.
      return new DecryptionMaterials(
          mpl.plaintextDataKey().map(SecretBytes::toByteArray).orElse(null),
          suite,
          materialsContext,
          mpl.symmetricSigningKey().map(SecretBytes::toByteArray).orElse(null),
          verificationKey);
    } finally {
      mpl.destroy();
    }
  }

  // StructuredEncryption's exception of the failure's kind, with the MPL exception as the cause and
  // its service and resource copied, so a caller one layer up copies them again without reading
  // the cause; the error code, request ID and retryability are read from the cause.
  // The MPL raises CONFLICT for a key store's conditional DynamoDB write, a service failure to
  // this caller. A kind added to the MPL later is one this code doesn't understand, so
  // it is reported as internal rather than let out as an MPL class.
  private static StructuredEncryptionException sameKind(MaterialProvidersException failure) {
    return builderOfKind(failure)
        .message(failure.getMessage())
        .cause(failure)
        .service(failure.service().orElse(null))
        .resource(failure.resource().orElse(null))
        .build();
  }

  private static StructuredEncryptionException.Builder<?, ?> builderOfKind(
      MaterialProvidersException failure) {
    switch (failure.kind()) {
      case SERVICE:
      case CONFLICT:
        return ServiceException.builder();
      case THROTTLING:
        return ThrottlingException.builder();
      case ACCESS_DENIED:
        return AccessDeniedException.builder();
      case RESOURCE_NOT_FOUND:
        return ResourceNotFoundException.builder();
      case DISPATCH:
        return NoResponseException.builder();
      case NO_MATCHING_DATA_KEY:
        return NoMatchingDataKeyException.builder();
      case VALIDATION:
        return ValidationException.builder();
      case INVALID_MATERIALS:
        return InvalidMaterialsException.builder();
      case ENCRYPTION_CONTEXT_MISMATCH:
        return EncryptionContextMismatchException.builder();
      case CRYPTOGRAPHIC:
        // One MPL kind for a failed check and for a provider that can't run an operation.
        return MplCryptographicFailures.isFailedCheck((CryptographicException) failure)
            ? VerificationFailedException.builder()
            : SecurityProviderException.builder();
      case CUSTOM_COMPONENT:
        return CustomComponentException.builder();
      default:
        // INTERNAL, and any kind added to the MPL later.
        return InternalException.builder();
    }
  }

  // The MPL decodes the key bytes when the key is read, before the MPL materials are destroyed
  // below, so materials a custom manager built with bad key bytes fail here. Dafny fails the same
  // bytes in the signature primitive, after its other checks, so the failure is held until the
  // key is used and reported as a primitive failure, with the MPL exception as the cause.
  private static Supplier<PrivateKey> signingKey(
      software.amazon.cryptography.materialproviders.EncryptionMaterials materials) {
    try {
      PrivateKey key = materials.signingPrivateKey().orElse(null);
      return () -> key;
    } catch (MaterialProvidersException e) {
      return () -> {
        throw undecodableKey(e);
      };
    }
  }

  private static Supplier<PublicKey> verificationKey(
      software.amazon.cryptography.materialproviders.DecryptionMaterials materials) {
    try {
      PublicKey key = materials.verificationPublicKey().orElse(null);
      return () -> key;
    } catch (MaterialProvidersException e) {
      return () -> {
        throw undecodableKey(e);
      };
    }
  }

  private static SecurityProviderException undecodableKey(MaterialProvidersException failure) {
    return SecurityProviderException.builder().message(failure.getMessage()).cause(failure).build();
  }

  private CryptographicMaterialsManager requiredEncryptionContextCmm(Set<String> requiredKeys) {
    return RequiredEncryptionContextCryptographicMaterialsManager.builder()
        .underlyingCmm(cmm)
        .requiredEncryptionContextKeys(requiredKeys)
        .build();
  }

  // base first, then the version-2 contribution. The DB-ESDK's base carries table and key names,
  // plus key values only for version 1: on encrypt when no field is SIGN_AND_INCLUDE, and on
  // decrypt for a version-1 header. Neither case adds version-2 entries. The version-2 map carries
  // aws-crypto-attr.<field> and the legend, so no DB-ESDK input shares a key; Dafny's
  // StructuredEncryption checks it anyway (Operations.dfy:798,1157).
  private static Map<String, byte[]> merge(
      Map<String, byte[]> baseContext, Map<String, byte[]> v2Context) {
    Map<String, byte[]> merged = new LinkedHashMap<>(baseContext);
    for (Map.Entry<String, byte[]> entry : v2Context.entrySet()) {
      if (merged.putIfAbsent(entry.getKey(), entry.getValue()) != null) {
        throw InternalException.builder()
            .message(
                "Internal Error - Structured Encryption encryption context overlaps with Item"
                    + " Encryptor encryption context.")
            .build();
      }
    }
    return merged;
  }

  // null when the CMM returned a suite that is not a DBE suite.
  private static AlgorithmSuite nativeSuite(
      software.amazon.cryptography.materialproviders.AlgorithmSuite suite) {
    return AlgorithmSuite.forBinaryId(suite.binaryId());
  }

  private static DbeAlgorithmSuite suiteForFlavor(byte flavor) {
    switch (flavor) {
      case 0x00:
        return DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384;
      case 0x01:
        return DbeAlgorithmSuite
            .ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384;
      default:
        // Header.deserialize has already rejected any other flavor.
        throw new IllegalStateException("Unknown message format flavor: " + (flavor & 0xFF));
    }
  }

  private static Map<String, String> toStringContext(Map<String, byte[]> context) {
    Map<String, String> out = new LinkedHashMap<>();
    context.forEach((key, value) -> out.put(key, new String(value, StandardCharsets.UTF_8)));
    return out;
  }

  private static Map<String, byte[]> toByteContext(Map<String, String> context) {
    Map<String, byte[]> out = new LinkedHashMap<>();
    context.forEach((key, value) -> out.put(key, value.getBytes(StandardCharsets.UTF_8)));
    return out;
  }
}
