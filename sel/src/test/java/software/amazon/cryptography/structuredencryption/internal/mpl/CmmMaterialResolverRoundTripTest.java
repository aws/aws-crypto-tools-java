// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal.mpl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.SecretBytes;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.exceptions.ConflictException;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.EncryptionContextMismatchException;
import software.amazon.cryptography.materialproviders.exceptions.ErrorKind;
import software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.StructuredEncryptionClient;
import software.amazon.cryptography.structuredencryption.exceptions.AccessDeniedException;
import software.amazon.cryptography.structuredencryption.exceptions.CustomComponentException;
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
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.structuredencryption.internal.Path;
import software.amazon.cryptography.structuredencryption.internal.Terminal;
import software.amazon.cryptography.structuredencryption.wire.Header;
import software.amazon.cryptography.structuredencryption.wire.PartialHeader;

/**
 * Exercises {@link CmmMaterialResolver} end to end: a record whose materials are resolved by the
 * bridge's {@code forEncrypt} MUST decrypt under materials the bridge's {@code forDecrypt} resolves
 * from the same CMM. This drives the real bridge for both legs, so a wrong conversion (mismatched
 * data key, dropped signing key, wrong suite, or a broken required-encryption-context union)
 * surfaces as a decryption failure or garbled plaintext. A Raw AES keyring keeps it offline — no
 * KMS.
 *
 * <p>Covered paths: the non-signing suite, the ECDSA P-384 signing suite (whose keys arrive as
 * MPL-decoded JCA keys), and a version-2 SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT field (which routes
 * through the Required-Encryption-Context CMM in both directions). Other tests check the requests
 * the bridge sends, such as the context it reproduces for a version-1 header, and its failures.
 */
class CmmMaterialResolverRoundTripTest {

  private static final String TABLE = "table";
  private static final byte[] TYPE_ID = {0, 1};
  private static final DbeAlgorithmSuite NON_SIGNING =
      DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384;
  private static final DbeAlgorithmSuite SIGNING =
      DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384;

  private CmmMaterialResolver resolver;

  @BeforeEach
  void setUp() {
    resolver = new CmmMaterialResolver(rawAesMaterialsManager());
  }

  private static CryptographicMaterialsManager rawAesMaterialsManager() {
    byte[] wrappingKey = new byte[32];
    Arrays.fill(wrappingKey, (byte) 0x2a);
    return DefaultCryptographicMaterialsManager.create(
        RawAesKeyring.builder()
            .keyNamespace("ns")
            .keyName("key")
            .wrappingKey(wrappingKey)
            .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
            .build());
  }

  @Test
  void nonSigningRoundTrip() {
    assertRoundTrip(baseItems(), NON_SIGNING);
  }

  @Test
  void signingRoundTrip() {
    assertRoundTrip(baseItems(), SIGNING);
  }

  @Test
  void requiredEncryptionContextRoundTrip() {
    List<CryptoItem> items = new ArrayList<>(baseItems());
    items.add(
        new CryptoItem(
            Path.ofAttribute("d"),
            terminal("delta"),
            CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT));
    assertRoundTrip(items, NON_SIGNING);
  }

  @Test
  void encryptRejectsABaseContextKeyThatAnIncludedAttributeAlsoProduces() {
    List<CryptoItem> items = new ArrayList<>(baseItems());
    items.add(
        new CryptoItem(
            Path.ofAttribute("d"),
            terminal("delta"),
            CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT));
    Map<String, byte[]> baseContext =
        Collections.singletonMap("aws-crypto-attr.d", "other".getBytes(StandardCharsets.UTF_8));

    InternalException thrown =
        assertThrowsExactly(
            InternalException.class, () -> resolver.forEncrypt(items, baseContext, NON_SIGNING));
    assertEquals(
        "Internal Error - Structured Encryption encryption context overlaps with Item Encryptor"
            + " encryption context.",
        thrown.getMessage());
  }

  // Dafny rebuilds the SIGN_AND_INCLUDE entries on decrypt only for a version-2 header. A version-1
  // header whose legend still marks a field "c" reaches the materials manager with the caller's
  // context alone, even when that context already holds the field's key, as a version-1 DB-ESDK
  // base context holds its key attributes.
  @Test
  void aVersionOneHeaderAddsNoIncludedFieldsToTheContext() {
    List<CryptoItem> items = new ArrayList<>(baseItems());
    items.add(
        new CryptoItem(
            Path.ofAttribute("d"),
            terminal("delta"),
            CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT));
    EncryptionMaterials encryptMaterials =
        resolver.forEncrypt(items, Collections.emptyMap(), NON_SIGNING);
    Map<String, Terminal> encrypted =
        StructuredEncryptionClient.encryptStructure(
                TABLE, terminalMap(items), cryptoSchema(items), encryptMaterials)
            .structure();
    PartialHeader written = Header.deserialize(encrypted.get("aws_dbe_head").value());
    // The whole encryption context is stored, so the keyring can unwrap the data key without
    // the included fields being reproduced.
    byte[] versionOneHeader =
        Header.serializeWithCommitment(
            new PartialHeader(
                1,
                written.flavor(),
                written.messageId(),
                written.legend(),
                encryptMaterials.encryptionContext(),
                written.dataKeys()),
            new byte[32],
            "HmacSHA512");
    List<DecryptMaterialsRequest> requests = new ArrayList<>();
    CryptographicMaterialsManager underlying = rawAesMaterialsManager();
    CryptographicMaterialsManager recording =
        new CryptographicMaterialsManager() {
          @Override
          public GetEncryptionMaterialsResponse getEncryptionMaterials(
              GetEncryptionMaterialsRequest request) {
            return underlying.getEncryptionMaterials(request);
          }

          @Override
          public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
            requests.add(request);
            return underlying.decryptMaterials(request);
          }
        };
    Map<String, AuthenticateAction> authSchema = authSchema(encrypted.keySet());

    Map<String, byte[]> baseContext =
        Collections.singletonMap(
            "aws-crypto-attr.d", encryptMaterials.encryptionContext().get("aws-crypto-attr.d"));

    new CmmMaterialResolver(recording)
        .forDecrypt(TABLE, authItems(encrypted, authSchema), versionOneHeader, baseContext);

    assertEquals(1, requests.size());
    assertTrue(requests.get(0).reproducedEncryptionContext().isPresent());
    assertEquals(
        EncryptionContext.fromUtf8(baseContext),
        requests.get(0).reproducedEncryptionContext().get());
  }

  @Test
  void decryptRejectsATableNameThatIsNotUtf8() {
    List<CryptoItem> items = baseItems();
    EncryptionMaterials encryptMaterials =
        resolver.forEncrypt(items, Collections.emptyMap(), NON_SIGNING);
    Map<String, Terminal> encrypted =
        StructuredEncryptionClient.encryptStructure(
                TABLE, terminalMap(items), cryptoSchema(items), encryptMaterials)
            .structure();
    Map<String, AuthenticateAction> authSchema = authSchema(encrypted.keySet());

    ValidationException thrown =
        assertThrows(
            ValidationException.class,
            () ->
                resolver.forDecrypt(
                    "\uD800",
                    authItems(encrypted, authSchema),
                    encrypted.get("aws_dbe_head").value(),
                    Collections.emptyMap()));
    assertEquals("Bad Table Name", thrown.getMessage());
  }

  // A materials manager failure reaches the caller as StructuredEncryption's exception of the same
  // kind, with the MPL exception as the cause and its service details copied, on both legs.
  @Test
  void materialsManagerFailuresBecomeTheSameKind() {
    AwsServiceException awsAnswer =
        AwsServiceException.builder()
            .awsErrorDetails(AwsErrorDetails.builder().errorCode("KMSInternalException").build())
            .requestId("request-1")
            .build();
    KmsKeyResource key = KmsKeyResource.of("arn:aws:kms:us-west-2:111122223333:key/k");
    Map<MaterialProvidersException, Class<? extends StructuredEncryptionException>> kinds =
        new LinkedHashMap<>();
    kinds.put(mpl("SERVICE", awsAnswer, key), ServiceException.class);
    kinds.put(
        new ConflictException("conflict", awsAnswer, Service.DYNAMODB, key),
        ServiceException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "throttled", awsAnswer, Service.KMS, key),
        ThrottlingException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
            "denied", awsAnswer, Service.KMS, key),
        AccessDeniedException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.ResourceNotFoundException(
            "missing", awsAnswer, Service.KMS, key),
        ResourceNotFoundException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.DispatchException(
            "no answer", awsAnswer, Service.KMS, key),
        NoResponseException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
            "no key", Collections.emptyList()),
        NoMatchingDataKeyException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
            "invalid", awsAnswer, Service.KMS, key),
        ValidationException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.InvalidMaterialsException(
            "bad materials", awsAnswer, Service.KMS, key),
        InvalidMaterialsException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.InternalException(
            "bug", awsAnswer, Service.KMS, key),
        InternalException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.CustomComponentException(
            "caller's keyring failed",
            new IllegalStateException("caller's keyring failed"),
            Service.KMS,
            key),
        CustomComponentException.class);
    // eachMplKindBecomesItsStructuredEncryptionKind covers the two kinds whose class depends on
    // more
    // than the kind; every other MPL kind needs an entry here, so a kind the MPL adds fails this
    // test.
    Set<ErrorKind> covered =
        EnumSet.of(ErrorKind.CRYPTOGRAPHIC, ErrorKind.ENCRYPTION_CONTEXT_MISMATCH);
    kinds.keySet().forEach(failure -> covered.add(failure.kind()));
    assertEquals(
        EnumSet.allOf(ErrorKind.class),
        covered,
        "an MPL kind with no chosen StructuredEncryption class");
    Map<String, Terminal> record = encryptedRecord();
    List<AuthItem> authItems = authItems(record, authSchema(record.keySet()));
    byte[] headerBytes = record.get("aws_dbe_head").value();

    kinds.forEach(
        (failure, expected) -> {
          CmmMaterialResolver failing = new CmmMaterialResolver(throwing(failure));
          Map<String, StructuredEncryptionException> legs = new LinkedHashMap<>();
          legs.put(
              "encrypt",
              assertThrowsExactly(
                  expected,
                  () -> failing.forEncrypt(baseItems(), Collections.emptyMap(), NON_SIGNING)));
          legs.put(
              "decrypt",
              assertThrowsExactly(
                  expected,
                  () -> failing.forDecrypt(TABLE, authItems, headerBytes, Collections.emptyMap())));
          legs.forEach(
              (leg, thrown) -> {
                String label = failure.kind() + " on " + leg;
                assertSame(failure, thrown.getCause(), label);
                assertEquals(0, thrown.getSuppressed().length, label);
                assertEquals(failure.getMessage(), thrown.getMessage(), label);
                assertEquals(failure.service(), thrown.service(), label);
                assertSame(failure.resource().orElse(null), thrown.resource().orElse(null), label);
                assertEquals(failure.requestId(), thrown.requestId(), label);
                assertEquals(failure.retryable(), thrown.retryable(), label);
              });
        });
  }

  // StructuredEncryption doesn't compile against Bouncy Castle; the MPL brings it at run time.
  private static Throwable bouncyCastle(String simpleName) {
    try {
      return Class.forName("org.bouncycastle.crypto." + simpleName)
          .asSubclass(Throwable.class)
          .getConstructor(String.class)
          .newInstance("bc");
    } catch (ReflectiveOperationException e) {
      throw new LinkageError(e.getMessage(), e);
    }
  }

  // An encryption context mismatch has its own kind; the MPL's one cryptographic kind is a failed
  // verification with no cause, a rejected tag or Bouncy Castle's failed RSA unwrap as the cause,
  // and a provider failure with another cause; a data key for another key is a no-match. On both
  // legs, with the MPL exception as the cause and its message.
  @Test
  void eachMplKindBecomesItsStructuredEncryptionKind() {
    Map<MaterialProvidersException, Class<? extends StructuredEncryptionException>> kinds =
        new LinkedHashMap<>();
    kinds.put(
        new EncryptionContextMismatchException("context differs"),
        software.amazon.cryptography.structuredencryption.exceptions
            .EncryptionContextMismatchException.class);
    kinds.put(
        new CryptographicException("Tag mismatch", new AEADBadTagException("Tag mismatch")),
        VerificationFailedException.class);
    kinds.put(
        new CryptographicException("Commitment keys do not match"),
        VerificationFailedException.class);
    kinds.put(
        new CryptographicException("rsa", bouncyCastle("InvalidCipherTextException")),
        VerificationFailedException.class);
    // OutputLengthException extends DataLengthException.
    kinds.put(
        new CryptographicException("rsa", bouncyCastle("OutputLengthException")),
        VerificationFailedException.class);
    kinds.put(
        new CryptographicException("rsa", new IllegalStateException("RSA engine")),
        SecurityProviderException.class);
    // AEADBadTagException extends BadPaddingException; only the tag failure is a failed check.
    kinds.put(
        new CryptographicException("padding", new BadPaddingException("padding")),
        SecurityProviderException.class);
    kinds.put(
        new CryptographicException("no EC", new NoSuchAlgorithmException("no EC")),
        SecurityProviderException.class);
    kinds.put(
        new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
            "for another key"),
        software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException
            .class);
    Map<String, Terminal> record = encryptedRecord();
    List<AuthItem> authItems = authItems(record, authSchema(record.keySet()));
    byte[] headerBytes = record.get("aws_dbe_head").value();

    kinds.forEach(
        (failure, expected) -> {
          CmmMaterialResolver failing = new CmmMaterialResolver(throwing(failure));
          String label = failure.getMessage();
          StructuredEncryptionException onEncrypt =
              assertThrowsExactly(
                  expected,
                  () -> failing.forEncrypt(baseItems(), Collections.emptyMap(), NON_SIGNING),
                  label + " on encrypt");
          StructuredEncryptionException onDecrypt =
              assertThrowsExactly(
                  expected,
                  () -> failing.forDecrypt(TABLE, authItems, headerBytes, Collections.emptyMap()),
                  label + " on decrypt");
          assertSame(failure, onEncrypt.getCause(), label + " on encrypt");
          assertSame(failure, onDecrypt.getCause(), label + " on decrypt");
          assertEquals(failure.getMessage(), onEncrypt.getMessage(), label + " on encrypt");
          assertEquals(failure.getMessage(), onDecrypt.getMessage(), label + " on decrypt");
        });
  }

  // Materials a custom manager built with an empty signing key fail where Dafny first uses the
  // key, the footer signature, as a provider failure with the MPL exception as the cause.
  @Test
  void aSigningKeyTheMplCannotDecodeIsASecurityProviderFailure() {
    software.amazon.cryptography.materialproviders.EncryptionMaterials badKey =
        software.amazon.cryptography.materialproviders.EncryptionMaterials.builder(SIGNING)
            .signingKeyPair(new byte[0], new byte[49])
            .build()
            .withPlaintextDataKey(SecretBytes.copyOf(new byte[32]))
            .withEncryptedDataKey(
                software.amazon.cryptography.materialproviders.EncryptedDataKey.builder()
                    .keyProviderIdUtf8("provider".getBytes(StandardCharsets.UTF_8))
                    .keyProviderInfo(new byte[] {1})
                    .ciphertext(new byte[] {2})
                    .build(),
                SecretBytes.copyOf(new byte[48]));

    EncryptionMaterials resolved =
        returning(badKey).forEncrypt(baseItems(), Collections.emptyMap(), SIGNING);
    SecurityProviderException thrown =
        assertThrowsExactly(
            SecurityProviderException.class,
            () ->
                StructuredEncryptionClient.encryptStructure(
                    TABLE, terminalMap(baseItems()), cryptoSchema(baseItems()), resolved));
    assertEquals("ECDSA signing key is empty.", thrown.getMessage());
    assertEquals(
        software.amazon.cryptography.materialproviders.exceptions.ValidationException.class,
        thrown.getCause().getClass());
  }

  // Dafny checks for a data key before it touches the signing key, so materials with neither a
  // data key nor a decodable signing key fail the data key check.
  @Test
  void materialsWithoutADataKeyFailThatCheckBeforeTheSigningKeyIsRead() {
    software.amazon.cryptography.materialproviders.EncryptionMaterials noDataKey =
        software.amazon.cryptography.materialproviders.EncryptionMaterials.builder(SIGNING)
            .signingKeyPair(new byte[0], new byte[49])
            .build();
    CmmMaterialResolver resolver = returning(noDataKey);
    InvalidMaterialsException thrown =
        assertThrowsExactly(
            InvalidMaterialsException.class,
            () ->
                StructuredEncryptionClient.encryptStructure(
                    TABLE,
                    terminalMap(baseItems()),
                    cryptoSchema(baseItems()),
                    resolver.forEncrypt(baseItems(), Collections.emptyMap(), SIGNING)));
    assertEquals("Encryption material has no key", thrown.getMessage());
  }

  // The same on decrypt: a verification key in the stored context that is not a curve point fails
  // only when the signature is verified. Here the data key is wrong, so the header commitment,
  // which Dafny checks first, fails before that.
  @Test
  void aVerificationKeyTheMplCannotDecodeIsASecurityProviderFailure() {
    software.amazon.cryptography.materialproviders.DecryptionMaterials badKey =
        software.amazon.cryptography.materialproviders.DecryptionMaterials.builder(SIGNING)
            .encryptionContext(
                Collections.singletonMap(
                    "aws-crypto-public-key",
                    java.util.Base64.getEncoder().encodeToString(new byte[49])))
            .build()
            .withPlaintextDataKey(
                SecretBytes.copyOf(new byte[32]), SecretBytes.copyOf(new byte[48]));
    CmmMaterialResolver returningBadKey =
        new CmmMaterialResolver(
            new CryptographicMaterialsManager() {
              @Override
              public GetEncryptionMaterialsResponse getEncryptionMaterials(
                  GetEncryptionMaterialsRequest request) {
                throw new UnsupportedOperationException();
              }

              @Override
              public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
                return DecryptMaterialsResponse.builder().decryptionMaterials(badKey).build();
              }
            });
    Map<String, Terminal> record = encryptedRecord();
    List<AuthItem> authItems = authItems(record, authSchema(record.keySet()));
    byte[] headerBytes = record.get("aws_dbe_head").value();

    DecryptionMaterials resolved =
        returningBadKey.forDecrypt(TABLE, authItems, headerBytes, Collections.emptyMap());
    assertThrowsExactly(
        VerificationFailedException.class,
        () ->
            StructuredEncryptionClient.decryptStructure(
                TABLE, record, authSchema(record.keySet()), resolved));
    SecurityProviderException thrown =
        assertThrowsExactly(
            SecurityProviderException.class, () -> resolved.verificationKey().get());
    assertTrue(
        thrown.getMessage().startsWith("Could not decode Elliptic Curve point"),
        thrown.getMessage());
    assertEquals(
        software.amazon.cryptography.materialproviders.exceptions.ValidationException.class,
        thrown.getCause().getClass());
  }

  private static CmmMaterialResolver returning(
      software.amazon.cryptography.materialproviders.EncryptionMaterials materials) {
    return new CmmMaterialResolver(
        new CryptographicMaterialsManager() {
          @Override
          public GetEncryptionMaterialsResponse getEncryptionMaterials(
              GetEncryptionMaterialsRequest request) {
            return GetEncryptionMaterialsResponse.builder().encryptionMaterials(materials).build();
          }

          @Override
          public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
            throw new UnsupportedOperationException();
          }
        });
  }

  private static software.amazon.cryptography.materialproviders.exceptions.ServiceException mpl(
      String message, AwsServiceException cause, KmsKeyResource key) {
    return new software.amazon.cryptography.materialproviders.exceptions.ServiceException(
        message, cause, Service.KMS, key);
  }

  private static CryptographicMaterialsManager throwing(RuntimeException failure) {
    return new CryptographicMaterialsManager() {
      @Override
      public GetEncryptionMaterialsResponse getEncryptionMaterials(
          GetEncryptionMaterialsRequest request) {
        throw failure;
      }

      @Override
      public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
        throw failure;
      }
    };
  }

  private Map<String, Terminal> encryptedRecord() {
    List<CryptoItem> items = baseItems();
    return StructuredEncryptionClient.encryptStructure(
            TABLE,
            terminalMap(items),
            cryptoSchema(items),
            resolver.forEncrypt(items, Collections.emptyMap(), NON_SIGNING))
        .structure();
  }

  // Resolve encrypt materials via the bridge, encrypt, resolve decrypt materials
  // via the bridge from the produced header, decrypt, and assert every original
  // value is recovered.
  private void assertRoundTrip(List<CryptoItem> items, DbeAlgorithmSuite suiteId) {
    Map<String, Terminal> plaintext = terminalMap(items);
    Map<String, CryptoAction> cryptoSchema = cryptoSchema(items);

    EncryptionMaterials encryptMaterials =
        resolver.forEncrypt(items, Collections.emptyMap(), suiteId);
    Map<String, Terminal> encrypted =
        StructuredEncryptionClient.encryptStructure(
                TABLE, plaintext, cryptoSchema, encryptMaterials)
            .structure();

    Map<String, AuthenticateAction> authSchema = authSchema(encrypted.keySet());
    List<AuthItem> authItems = authItems(encrypted, authSchema);
    byte[] headerBytes = encrypted.get("aws_dbe_head").value();

    DecryptionMaterials decryptMaterials =
        resolver.forDecrypt(TABLE, authItems, headerBytes, Collections.emptyMap());
    Map<String, Terminal> decrypted =
        StructuredEncryptionClient.decryptStructure(TABLE, encrypted, authSchema, decryptMaterials)
            .structure();

    assertEquals(plaintext.keySet(), decrypted.keySet());
    plaintext.forEach(
        (name, original) -> assertArrayEquals(original.value(), decrypted.get(name).value()));
  }

  private static List<CryptoItem> baseItems() {
    return new ArrayList<>(
        Arrays.asList(
            new CryptoItem(Path.ofAttribute("a"), terminal("alpha"), CryptoAction.ENCRYPT_AND_SIGN),
            new CryptoItem(Path.ofAttribute("b"), terminal("bravo"), CryptoAction.SIGN_ONLY),
            new CryptoItem(Path.ofAttribute("c"), terminal("charlie"), CryptoAction.DO_NOTHING)));
  }

  private static Map<String, Terminal> terminalMap(List<CryptoItem> items) {
    Map<String, Terminal> map = new LinkedHashMap<>();
    for (CryptoItem item : items) {
      map.put(item.key().segments().get(0), item.data());
    }
    return map;
  }

  private static Map<String, CryptoAction> cryptoSchema(List<CryptoItem> items) {
    Map<String, CryptoAction> schema = new LinkedHashMap<>();
    for (CryptoItem item : items) {
      schema.put(item.key().segments().get(0), item.action());
    }
    return schema;
  }

  // Only the original signed attributes (ENCRYPT_AND_SIGN, SIGN_ONLY,
  // SIGN_AND_INCLUDE) are SIGN — each consumes one legend byte. The reserved
  // aws_dbe_ header/footer and the DO_NOTHING field are DO_NOT_SIGN: the header
  // carries the legend rather than being counted by it.
  private static Map<String, AuthenticateAction> authSchema(Set<String> keys) {
    Map<String, AuthenticateAction> schema = new LinkedHashMap<>();
    for (String key : keys) {
      boolean signed = key.equals("a") || key.equals("b") || key.equals("d");
      schema.put(key, signed ? AuthenticateAction.SIGN : AuthenticateAction.DO_NOT_SIGN);
    }
    return schema;
  }

  private static List<AuthItem> authItems(
      Map<String, Terminal> encrypted, Map<String, AuthenticateAction> authSchema) {
    List<AuthItem> items = new ArrayList<>(encrypted.size());
    encrypted.forEach(
        (name, terminal) ->
            items.add(new AuthItem(Path.ofAttribute(name), terminal, authSchema.get(name))));
    return items;
  }

  private static Terminal terminal(String value) {
    return new Terminal(value.getBytes(StandardCharsets.UTF_8), TYPE_ID);
  }
}
