// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.parity;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.StructuredEncryptionClient;
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.Path;
import software.amazon.cryptography.structuredencryption.internal.Terminal;
import software.amazon.cryptography.structuredencryption.internal.mpl.CmmMaterialResolver;

/**
 * Proves byte-level interop between the native pipeline and the published Dafny DB-ESDK: a record
 * encrypted by one MUST decrypt under the other, in both directions, for the non-signing suite
 * (recipient tags only), the ECDSA P-384 signing suite, and a version-2 record (a
 * SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT field). Each side uses its own MPL's Raw AES keyring with
 * the same namespace, name and wrapping key, so either can unwrap the other's data key, and the
 * test stays offline.
 */
class CrossDecryptParityTest {

  private static final String TABLE = "table";
  private static final byte[] TYPE_ID = {0, 1};
  private static final String KEY_NAMESPACE = "ns";
  private static final String KEY_NAME = "key";
  private static final String FOOTER = "aws_dbe_foot";
  private static final DbeAlgorithmSuite SIGNING_SUITE =
      DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384;
  // One encrypted data key (one Raw AES keyring): a 48-byte recipient tag, then the signature.
  private static final int SIGNING_FOOTER_LENGTH = 48 + 103;

  private CmmMaterialResolver nativeMaterials;
  private DafnyStructuredEncryption dafny;

  @BeforeEach
  void setUp() {
    byte[] wrappingKey = new byte[32];
    Arrays.fill(wrappingKey, (byte) 0x2a);
    nativeMaterials =
        new CmmMaterialResolver(
            DefaultCryptographicMaterialsManager.create(
                RawAesKeyring.builder()
                    .keyNamespace(KEY_NAMESPACE)
                    .keyName(KEY_NAME)
                    .wrappingKey(wrappingKey)
                    .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                    .build()));
    dafny = new DafnyStructuredEncryption(KEY_NAMESPACE, KEY_NAME, wrappingKey);
  }

  @Test
  void nonSigningNativeEncryptDecryptsUnderDafny() {
    assertNativeEncryptDafnyDecrypt(
        DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384, V1_FIELDS);
  }

  // Footer.dfy fixes the ECDSA P-384 signature at 103 bytes (the fixed-length DER encoding the MPL
  // primitives return), where footer.md says 96; native follows Dafny.
  @Test
  void signingNativeEncryptDecryptsUnderDafny() {
    Map<String, byte[][]> record = nativeEncrypt(SIGNING_SUITE, V1_FIELDS);
    assertEquals(SIGNING_FOOTER_LENGTH, record.get(FOOTER)[1].length);
    assertDafnyDecrypts(record, V1_FIELDS);
  }

  @Test
  void nonSigningDafnyEncryptDecryptsUnderNative() {
    assertDafnyEncryptNativeDecrypt(
        DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384, V1_FIELDS);
  }

  @Test
  void signingDafnyEncryptDecryptsUnderNative() {
    Map<String, byte[][]> record = dafnyEncrypt(SIGNING_SUITE, V1_FIELDS);
    // A check on the oracle: the record native decrypts carries Dafny's 103-byte signature.
    assertEquals(SIGNING_FOOTER_LENGTH, record.get(FOOTER)[1].length);
    assertNativeDecrypts(record, V1_FIELDS);
  }

  // A SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT field forces version 2: its value is
  // added to the encryption context, kept out of the stored header by a Required
  // Encryption Context CMM but bound in the footer, so each side must rebuild the
  // same context from the record to decrypt the other's output.
  @Test
  void v2NativeEncryptDecryptsUnderDafny() {
    assertNativeEncryptDafnyDecrypt(
        DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384, V2_FIELDS);
  }

  @Test
  void v2DafnyEncryptDecryptsUnderNative() {
    assertDafnyEncryptNativeDecrypt(
        DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384, V2_FIELDS);
  }

  private static final Map<String, CryptoAction> V1_FIELDS =
      fields(
          "a", CryptoAction.ENCRYPT_AND_SIGN,
          "b", CryptoAction.SIGN_ONLY,
          "c", CryptoAction.DO_NOTHING);
  private static final Map<String, CryptoAction> V2_FIELDS =
      fields(
          "a", CryptoAction.ENCRYPT_AND_SIGN,
          "b", CryptoAction.SIGN_ONLY,
          "c", CryptoAction.DO_NOTHING,
          "d", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT);

  private void assertNativeEncryptDafnyDecrypt(
      DbeAlgorithmSuite suite, Map<String, CryptoAction> actions) {
    assertDafnyDecrypts(nativeEncrypt(suite, actions), actions);
  }

  private Map<String, byte[][]> nativeEncrypt(
      DbeAlgorithmSuite suite, Map<String, CryptoAction> actions) {
    List<CryptoItem> items = new ArrayList<>();
    actions.forEach(
        (name, action) ->
            items.add(new CryptoItem(Path.ofAttribute(name), terminal(name), action)));
    List<CryptoItem> encrypted =
        StructuredEncryptionClient.encryptPathStructure(
                TABLE, items, nativeMaterials.forEncrypt(items, Collections.emptyMap(), suite))
            .structure();

    Map<String, byte[][]> record = new LinkedHashMap<>();
    for (CryptoItem item : encrypted) {
      record.put(
          item.key().segments().get(0), new byte[][] {item.data().typeId(), item.data().value()});
    }
    return record;
  }

  private void assertDafnyDecrypts(
      Map<String, byte[][]> record, Map<String, CryptoAction> actions) {
    Map<String, byte[][]> decrypted = dafny.decrypt(TABLE, record, signed(actions));

    assertEquals(actions.keySet(), decrypted.keySet());
    for (String name : actions.keySet()) {
      assertArrayEquals(TYPE_ID, decrypted.get(name)[0], name);
      assertArrayEquals(plaintext(name), decrypted.get(name)[1], name);
    }
  }

  private void assertDafnyEncryptNativeDecrypt(
      DbeAlgorithmSuite suite, Map<String, CryptoAction> actions) {
    assertNativeDecrypts(dafnyEncrypt(suite, actions), actions);
  }

  private Map<String, byte[][]> dafnyEncrypt(
      DbeAlgorithmSuite suite, Map<String, CryptoAction> actions) {
    Map<String, byte[][]> plaintext = new LinkedHashMap<>();
    Map<String, String> actionNames = new LinkedHashMap<>();
    actions.forEach(
        (name, action) -> {
          plaintext.put(name, new byte[][] {TYPE_ID, plaintext(name)});
          actionNames.put(name, action.name());
        });
    return dafny.encrypt(TABLE, plaintext, actionNames, suite.name());
  }

  private void assertNativeDecrypts(
      Map<String, byte[][]> record, Map<String, CryptoAction> actions) {
    Set<String> signed = signed(actions);
    List<AuthItem> authItems = new ArrayList<>();
    Map<String, Terminal> encrypted = new LinkedHashMap<>();
    Map<String, AuthenticateAction> schema = new LinkedHashMap<>();
    record.forEach(
        (name, field) -> {
          Terminal terminal = new Terminal(field[1], field[0]);
          AuthenticateAction action =
              signed.contains(name) ? AuthenticateAction.SIGN : AuthenticateAction.DO_NOT_SIGN;
          encrypted.put(name, terminal);
          schema.put(name, action);
          authItems.add(new AuthItem(Path.ofAttribute(name), terminal, action));
        });
    Map<String, Terminal> decrypted =
        StructuredEncryptionClient.decryptStructure(
                TABLE,
                encrypted,
                schema,
                nativeMaterials.forDecrypt(
                    TABLE,
                    authItems,
                    encrypted.get("aws_dbe_head").value(),
                    Collections.emptyMap()))
            .structure();

    assertEquals(actions.keySet(), decrypted.keySet());
    for (String name : actions.keySet()) {
      assertArrayEquals(TYPE_ID, decrypted.get(name).typeId(), name);
      assertArrayEquals(plaintext(name), decrypted.get(name).value(), name);
    }
  }

  private static Map<String, CryptoAction> fields(Object... nameAndAction) {
    Map<String, CryptoAction> out = new LinkedHashMap<>();
    for (int i = 0; i < nameAndAction.length; i += 2) {
      out.put((String) nameAndAction[i], (CryptoAction) nameAndAction[i + 1]);
    }
    return out;
  }

  private static Set<String> signed(Map<String, CryptoAction> actions) {
    Set<String> signed = new HashSet<>();
    actions.forEach(
        (name, action) -> {
          if (action != CryptoAction.DO_NOTHING) {
            signed.add(name);
          }
        });
    return signed;
  }

  private static Terminal terminal(String name) {
    return new Terminal(plaintext(name), TYPE_ID);
  }

  // Each field's plaintext is its name repeated, so a swapped field fails the comparison.
  private static byte[] plaintext(String name) {
    return (name + name + name).getBytes(StandardCharsets.UTF_8);
  }
}
