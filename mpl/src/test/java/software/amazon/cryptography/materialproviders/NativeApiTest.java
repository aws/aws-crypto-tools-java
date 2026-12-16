// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.EncryptionContextMismatchException;
import software.amazon.cryptography.materialproviders.exceptions.ErrorKind;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;
import software.amazon.cryptography.materialproviders.internal.primitives.AesGcm;
import software.amazon.cryptography.materialproviders.internal.primitives.EcKeys;
import software.amazon.cryptography.materialproviders.internal.primitives.RsaKeyGeneration;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.PaddingScheme;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawRsaKeyring;

// Native API behavior the old-API differential tests cannot see: error kinds, documented orders,
// and defensive copies.
class NativeApiTest {

  private static final byte[][] RSA = RsaKeyGeneration.generateKeyPair(2048);

  @Test
  void aTamperedRsaKeyIsAVerificationFailure() {
    RawRsaKeyring keyring = rsa(RSA[0].clone(), RSA[1].clone());
    EncryptionMaterials encrypted =
        keyring
            .onEncrypt(
                OnEncryptRequest.builder()
                    .materials(
                        EncryptionMaterials.builder(
                                EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                            .build())
                    .build())
            .materials();
    EncryptedDataKey edk = encrypted.encryptedDataKeys().get(0);
    byte[] ciphertext = edk.ciphertext();
    ciphertext[5] ^= 1;
    NoMatchingDataKeyException e =
        assertThrows(
            NoMatchingDataKeyException.class,
            () ->
                keyring.onDecrypt(
                    OnDecryptRequest.builder()
                        .materials(decryption())
                        .encryptedDataKeys(
                            Collections.singletonList(
                                EncryptedDataKey.builder()
                                    .keyProviderId(edk.keyProviderId())
                                    .keyProviderInfo(edk.keyProviderInfo())
                                    .ciphertext(ciphertext)
                                    .build()))
                        .build()));
    assertInstanceOf(CryptographicException.class, e.failures().get(0));
  }

  @Test
  void anUnparsableRsaKeyIsAValidationFailure() {
    RawRsaKeyring keyring =
        rsa("not a key".getBytes(java.nio.charset.StandardCharsets.US_ASCII), null);
    assertThrows(
        ValidationException.class,
        () ->
            keyring.onEncrypt(
                OnEncryptRequest.builder()
                    .materials(
                        EncryptionMaterials.builder(
                                EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                            .build())
                    .build()));
  }

  @Test
  void anEmptyVerificationKeyIsAValidationFailure() {
    ValidationException e =
        assertThrows(
            ValidationException.class,
            () -> EcKeys.publicKey(AlgorithmSuite.Signature.ECDSA_P384, new byte[0]));
    assertEquals(EcKeys.EMPTY_VERIFICATION_KEY, e.getMessage());
    assertThrows(
        ValidationException.class,
        () -> EcKeys.privateKey(AlgorithmSuite.Signature.ECDSA_P384, new byte[0]));
  }

  @Test
  void theRsaKeyringKeepsItsOwnCopiesOfTheKeys() {
    byte[] publicKey = RSA[0].clone();
    SecretBytes privateKey = SecretBytes.copyOf(RSA[1]);
    RawRsaKeyring keyring = rsa(publicKey, privateKey);
    Arrays.fill(publicKey, (byte) 0);
    privateKey.destroy();
    EncryptionMaterials encrypted =
        keyring
            .onEncrypt(
                OnEncryptRequest.builder()
                    .materials(
                        EncryptionMaterials.builder(
                                EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                            .build())
                    .build())
            .materials();
    DecryptionMaterials decrypted =
        keyring
            .onDecrypt(
                OnDecryptRequest.builder()
                    .materials(decryption())
                    .encryptedDataKeys(encrypted.encryptedDataKeys())
                    .build())
            .materials();
    assertArrayEquals(
        encrypted.plaintextDataKey().get().toByteArray(),
        decrypted.plaintextDataKey().get().toByteArray());
  }

  // Keys only in the reproduced context become required keys in UTF-8 byte order.
  @Test
  void reproducedOnlyKeysAreRequiredInByteOrder() {
    RawRsaKeyring keyring = rsa(RSA[0].clone(), RSA[1].clone());
    DefaultCryptographicMaterialsManager cmm = DefaultCryptographicMaterialsManager.create(keyring);
    EncryptionContext context = EncryptionContext.of("d", "4", "b", "2", "c", "3", "\u00e9", "5");
    EncryptionMaterials encrypted =
        cmm.getEncryptionMaterials(
                GetEncryptionMaterialsRequest.builder()
                    .encryptionContext(context)
                    .commitmentPolicy(EsdkCommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                    .algorithmSuite(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                    .build())
            .encryptionMaterials();
    DecryptionMaterials decrypted =
        cmm.decryptMaterials(
                DecryptMaterialsRequest.builder()
                    .algorithmSuite(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                    .commitmentPolicy(EsdkCommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                    .encryptedDataKeys(encrypted.encryptedDataKeys())
                    .encryptionContext(EncryptionContext.empty())
                    .reproducedEncryptionContext(context)
                    .build())
            .decryptionMaterials();
    List<String> expected = Arrays.asList("b", "c", "d", "\u00e9");
    assertEquals(expected, decrypted.requiredEncryptionContextKeys());
  }

  // An edited or moved item (DB-ESDK) or a wrong context (ESDK) is its own kind, apart from
  // configuration errors.
  @Test
  void aReproducedValueThatDiffersIsAContextMismatch() {
    DefaultCryptographicMaterialsManager cmm =
        DefaultCryptographicMaterialsManager.create(rsa(RSA[0].clone(), RSA[1].clone()));
    CryptographicMaterialsManager required =
        software.amazon.cryptography.materialproviders.cmm
            .RequiredEncryptionContextCryptographicMaterialsManager.builder()
            .underlyingCmm(cmm)
            .requiredEncryptionContextKeys(Collections.singletonList("r"))
            .build();
    EncryptionMaterials encrypted =
        cmm.getEncryptionMaterials(
                GetEncryptionMaterialsRequest.builder()
                    .encryptionContext(EncryptionContext.of("a", "1"))
                    .commitmentPolicy(EsdkCommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                    .algorithmSuite(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                    .build())
            .encryptionMaterials();
    DecryptMaterialsRequest request =
        DecryptMaterialsRequest.builder()
            .algorithmSuite(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
            .commitmentPolicy(EsdkCommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
            .encryptedDataKeys(encrypted.encryptedDataKeys())
            .encryptionContext(EncryptionContext.of("a", "1"))
            .reproducedEncryptionContext(EncryptionContext.of("a", "2", "r", "x"))
            .build();
    for (CryptographicMaterialsManager manager : Arrays.asList(cmm, required)) {
      EncryptionContextMismatchException e =
          assertThrows(
              EncryptionContextMismatchException.class, () -> manager.decryptMaterials(request));
      assertEquals(
          "Encryption context does not match reproduced encryption context.", e.getMessage());
      assertEquals(ErrorKind.ENCRYPTION_CONTEXT_MISMATCH, e.kind());
    }
    // A missing required key stays a validation failure.
    DecryptMaterialsRequest missing =
        request.toBuilder().reproducedEncryptionContext(EncryptionContext.of("a", "1")).build();
    assertEquals(
        "Reproduced encryption context missing required keys.",
        assertThrows(ValidationException.class, () -> required.decryptMaterials(missing))
            .getMessage());
  }

  // A keyring tries only the encrypted data keys with its own provider ID; it reports each other
  // one
  // as for another key, and a key under its own name that doesn't decrypt as a failed check.
  @Test
  void theRawKeyringsTellAnotherKeyFromAWrongKey() {
    RawAesKeyring writer = aes("writer", (byte) 1);
    EncryptedDataKey edk =
        writer
            .onEncrypt(
                OnEncryptRequest.builder()
                    .materials(
                        EncryptionMaterials.builder(
                                EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                            .build())
                    .build())
            .materials()
            .encryptedDataKeys()
            .get(0);
    OnDecryptRequest request =
        OnDecryptRequest.builder()
            .materials(decryption())
            .encryptedDataKeys(Collections.singletonList(edk))
            .build();
    NoMatchingDataKeyException anotherKey =
        assertThrows(
            NoMatchingDataKeyException.class, () -> aes("reader", (byte) 1).onDecrypt(request));
    assertInstanceOf(NoMatchingDataKeyException.class, anotherKey.failures().get(0));
    NoMatchingDataKeyException wrongKey =
        assertThrows(
            NoMatchingDataKeyException.class, () -> aes("writer", (byte) 2).onDecrypt(request));
    CryptographicException failedCheck =
        assertInstanceOf(CryptographicException.class, wrongKey.failures().get(0));
    assertInstanceOf(AEADBadTagException.class, failedCheck.getCause());

    RawRsaKeyring rsaWriter = rsa(RSA[0].clone(), RSA[1].clone());
    EncryptedDataKey rsaEdk =
        rsaWriter
            .onEncrypt(
                OnEncryptRequest.builder()
                    .materials(
                        EncryptionMaterials.builder(
                                EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                            .build())
                    .build())
            .materials()
            .encryptedDataKeys()
            .get(0);
    RawRsaKeyring otherNamespace =
        RawRsaKeyring.builder()
            .keyNamespace("other")
            .keyName("name")
            .paddingScheme(PaddingScheme.OAEP_SHA256_MGF1)
            .privateKey(SecretBytes.copyOf(RSA[1].clone()))
            .build();
    NoMatchingDataKeyException rsaAnotherKey =
        assertThrows(
            NoMatchingDataKeyException.class,
            () ->
                otherNamespace.onDecrypt(
                    OnDecryptRequest.builder()
                        .materials(decryption())
                        .encryptedDataKeys(Collections.singletonList(rsaEdk))
                        .build()));
    assertInstanceOf(NoMatchingDataKeyException.class, rsaAnotherKey.failures().get(0));
  }

  // A rejected tag (a wrong key or changed data) and a provider that couldn't run AES-GCM are both
  // cryptographic
  // failures; the JCA exception is the cause, which tells them apart.
  @Test
  void anAesGcmDecryptFailureIsCryptographicWithTheJcaExceptionAsTheCause() {
    for (java.security.GeneralSecurityException jca :
        Arrays.asList(
            new AEADBadTagException("Tag mismatch"),
            new java.security.NoSuchAlgorithmException("no GCM"),
            new java.security.InvalidKeyException("bad key"),
            new javax.crypto.BadPaddingException("padding"))) {
      MaterialProvidersException failure = AesGcm.decryptFailure(jca);
      assertInstanceOf(CryptographicException.class, failure);
      assertSame(jca, failure.getCause());
    }
  }

  private static RawAesKeyring aes(String namespace, byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    return RawAesKeyring.builder()
        .keyNamespace(namespace)
        .keyName("key")
        .wrappingKey(key)
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static RawRsaKeyring rsa(byte[] publicKey, Object privateKey) {
    RawRsaKeyring.Builder builder =
        RawRsaKeyring.builder()
            .keyNamespace("ns")
            .keyName("name")
            .paddingScheme(PaddingScheme.OAEP_SHA256_MGF1);
    if (publicKey != null) {
      builder.publicKey(publicKey);
    }
    if (privateKey instanceof byte[]) {
      builder.privateKey(SecretBytes.copyOf((byte[]) privateKey));
    } else if (privateKey instanceof SecretBytes) {
      builder.privateKey((SecretBytes) privateKey);
    }
    return builder.build();
  }

  private static DecryptionMaterials decryption() {
    return DecryptionMaterials.builder(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
        .build();
  }
}
