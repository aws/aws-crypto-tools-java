// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.registry;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * Exercises the {@link NativeStructuredClient} seam end to end through a real native
 * MPL CMM (offline, Raw AES keyring), recording what the seam asks the CMM for: for a
 * SIGN_AND_INCLUDE field, the version-2 context as required context on encrypt and
 * the same context reproduced on decrypt. Interop with the Dafny implementation is proven by
 * StructuredEncryption's CrossDecryptParityTest, which drives the same
 * CmmMaterialResolver, and across the wire by {@code make orchestrate}.
 */
class NativeStructuredClientSeamTest {

  private static final String TABLE = "table";
  private static final byte[] STRING_TYPE = { 0, 1 };

  private RecordingCmm cmm;
  private NativeStructuredClient client;

  @BeforeEach
  void setUp() {
    byte[] wrappingKey = new byte[32];
    Arrays.fill(wrappingKey, (byte) 0x2a);
    cmm =
      new RecordingCmm(
        DefaultCryptographicMaterialsManager.create(
          RawAesKeyring
            .builder()
            .keyNamespace("ns")
            .keyName("key")
            .wrappingKey(wrappingKey)
            .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
            .build()
        )
      );
    client = new NativeStructuredClient(cmm);
  }

  @Test
  void encryptStructureRoundTrips() throws DbesdkClientException {
    Map<String, Terminal> encrypted = client.encryptStructure(TABLE, plaintext(), cryptoSchema());
    assertRecovered(
      client.decryptStructure(TABLE, encrypted, authenticateSchema(encrypted.keySet()))
    );
  }

  // The SIGN_AND_INCLUDE field forces version 2: the seam must ask the CMM to bind
  // the field and the legend as required context on encrypt, and supply the same
  // context again, rebuilt from the record, on decrypt.
  @Test
  void signAndIncludeEncryptStructureRoundTrips() throws DbesdkClientException {
    Map<String, Terminal> plaintext = plaintext();
    plaintext.put("d", terminal("delta"));
    Map<String, CryptoAction> schema = cryptoSchema();
    schema.put("d", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT);

    Map<String, Terminal> encrypted = client.encryptStructure(TABLE, plaintext, schema);
    Map<String, Terminal> decrypted = client.decryptStructure(
      TABLE,
      encrypted,
      authenticateSchema(encrypted.keySet())
    );

    assertRecovered(decrypted);
    assertArrayEquals("delta".getBytes(StandardCharsets.UTF_8), decrypted.get("d").value());

    Set<String> v2Keys = Set.of("aws-crypto-attr.d", "aws-crypto-legend");
    assertEquals(v2Keys, cmm.encryptRequests.get(0).encryptionContext().keySet());
    assertEquals(v2Keys, Set.copyOf(cmm.encryptRequests.get(0).requiredEncryptionContextKeys()));
    assertEquals(
      cmm.encryptRequests.get(0).encryptionContext(),
      cmm.decryptRequests.get(0).reproducedEncryptionContext().orElseThrow()
    );
  }

  private static void assertRecovered(Map<String, Terminal> decrypted) {
    assertArrayEquals("alpha".getBytes(StandardCharsets.UTF_8), decrypted.get("a").value());
    assertArrayEquals("bravo".getBytes(StandardCharsets.UTF_8), decrypted.get("b").value());
    assertArrayEquals("charlie".getBytes(StandardCharsets.UTF_8), decrypted.get("c").value());
  }

  private static Map<String, Terminal> plaintext() {
    Map<String, Terminal> map = new LinkedHashMap<>();
    map.put("a", terminal("alpha"));
    map.put("b", terminal("bravo"));
    map.put("c", terminal("charlie"));
    return map;
  }

  private static Map<String, CryptoAction> cryptoSchema() {
    Map<String, CryptoAction> schema = new LinkedHashMap<>();
    schema.put("a", CryptoAction.ENCRYPT_AND_SIGN);
    schema.put("b", CryptoAction.SIGN_ONLY);
    schema.put("c", CryptoAction.DO_NOTHING);
    return schema;
  }

  private static Map<String, AuthenticateAction> authenticateSchema(Set<String> keys) {
    Map<String, AuthenticateAction> schema = new LinkedHashMap<>();
    for (String key : keys) {
      boolean signed = key.equals("a") || key.equals("b") || key.equals("d");
      schema.put(key, signed ? AuthenticateAction.SIGN : AuthenticateAction.DO_NOT_SIGN);
    }
    return schema;
  }

  private static Terminal terminal(String value) {
    return new Terminal(value.getBytes(StandardCharsets.UTF_8), STRING_TYPE);
  }
}
