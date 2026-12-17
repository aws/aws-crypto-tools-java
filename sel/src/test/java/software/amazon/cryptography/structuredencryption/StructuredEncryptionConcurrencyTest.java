// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.structuredencryption.internal.AlgorithmSuite;
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.structuredencryption.internal.Path;
import software.amazon.cryptography.structuredencryption.internal.Terminal;

/**
 * AES-GCM must never reuse a (key, nonce) pair. Each field's key and nonce come from the record's
 * random message ID and the field's position among the encrypted fields (Crypt.dfy), so the checks
 * here are: concurrent encrypts under the same materials draw distinct message IDs, and the
 * encrypted fields of one record never share a (key, nonce).
 */
class StructuredEncryptionConcurrencyTest {

  private static final String TABLE = "table";
  private static final byte[] TYPE_ID = {0, 1};
  private static final byte[] DATA_KEY = filled((byte) 0x11, 32);
  private static final byte[] SIGNING_KEY = filled((byte) 0x22, 32);
  private static final AlgorithmSuite SUITE = AlgorithmSuite.forBinaryId(new byte[] {0x67, 0x00});
  private static final int THREADS = 8;
  private static final int OPERATIONS_PER_THREAD = 64;
  // aws_dbe_head: version (1 byte), flavor (1 byte), then the 32-byte message ID.
  private static final int MESSAGE_ID_OFFSET = 2;
  private static final int MESSAGE_ID_LENGTH = 32;

  // Every record from 512 concurrent encrypts with one set of materials has its own message ID, and
  // each decrypts to the value it was encrypted from.
  @Test
  void concurrentEncryptsDrawDistinctMessageIdsAndKeepTheirOwnValues() throws Exception {
    EncryptionMaterials encryptionMaterials = encryptionMaterials();
    DecryptionMaterials decryptionMaterials = decryptionMaterials();
    Set<String> messageIds = ConcurrentHashMap.newKeySet();
    int operations = THREADS * OPERATIONS_PER_THREAD;
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(THREADS);
    try {
      List<Future<String>> results = new ArrayList<>(operations);
      for (int i = 0; i < operations; i++) {
        String value = "value-" + i;
        Callable<String> task =
            () -> {
              start.await();
              List<CryptoItem> encrypted =
                  StructuredEncryptionClient.encryptPathStructure(
                          TABLE, plaintext(value), encryptionMaterials)
                      .structure();
              messageIds.add(messageIdOf(encrypted));
              List<CryptoItem> decrypted =
                  StructuredEncryptionClient.decryptPathStructure(
                          TABLE, authItemsFrom(encrypted), decryptionMaterials)
                      .structure();
              return new String(valueOf(decrypted, "a"), StandardCharsets.UTF_8);
            };
        results.add(pool.submit(task));
      }
      start.countDown();
      for (int i = 0; i < operations; i++) {
        assertEquals("value-" + i, results.get(i).get(60, TimeUnit.SECONDS));
      }
    } finally {
      pool.shutdownNow();
    }
    assertEquals(operations, messageIds.size());
  }

  // Fields that share a (key, nonce) and a plaintext get the same ciphertext body, since AES-GCM is
  // counter mode (the AAD changes only the tag). So 64 ENCRYPT_AND_SIGN fields with one plaintext
  // must give 64 different ciphertext bodies.
  @Test
  void encryptedFieldsOfOneRecordNeverShareAKeyAndNonce() {
    int fields = 64;
    byte[] value = "same value in every field".getBytes(StandardCharsets.UTF_8);
    List<CryptoItem> plaintext = new ArrayList<>(fields);
    for (int i = 0; i < fields; i++) {
      plaintext.add(
          new CryptoItem(
              Path.ofAttribute("field" + i),
              new Terminal(value, TYPE_ID),
              CryptoAction.ENCRYPT_AND_SIGN));
    }
    List<CryptoItem> encrypted =
        StructuredEncryptionClient.encryptPathStructure(TABLE, plaintext, encryptionMaterials())
            .structure();

    Set<String> bodies = new HashSet<>();
    for (int i = 0; i < fields; i++) {
      byte[] stored = valueOf(encrypted, "field" + i);
      // Stored form: 2-byte type ID, ciphertext of the plaintext's length, 16-byte tag.
      assertEquals(2 + value.length + 16, stored.length);
      bodies.add(Arrays.toString(Arrays.copyOfRange(stored, 2, 2 + value.length)));
    }
    assertEquals(fields, bodies.size());
  }

  private static List<CryptoItem> plaintext(String value) {
    return Arrays.asList(
        new CryptoItem(
            Path.ofAttribute("a"),
            new Terminal(value.getBytes(StandardCharsets.UTF_8), TYPE_ID),
            CryptoAction.ENCRYPT_AND_SIGN),
        new CryptoItem(
            Path.ofAttribute("b"),
            new Terminal("bravo".getBytes(StandardCharsets.UTF_8), TYPE_ID),
            CryptoAction.SIGN_ONLY));
  }

  private static String messageIdOf(List<CryptoItem> encrypted) {
    byte[] header = valueOf(encrypted, "aws_dbe_head");
    assertTrue(header.length > MESSAGE_ID_OFFSET + MESSAGE_ID_LENGTH);
    return Arrays.toString(
        Arrays.copyOfRange(header, MESSAGE_ID_OFFSET, MESSAGE_ID_OFFSET + MESSAGE_ID_LENGTH));
  }

  private static byte[] valueOf(List<CryptoItem> items, String name) {
    for (CryptoItem item : items) {
      if (item.key().segments().get(0).equals(name)) {
        return item.data().value();
      }
    }
    throw new AssertionError("no field " + name);
  }

  private static List<AuthItem> authItemsFrom(List<CryptoItem> encrypted) {
    List<AuthItem> auth = new ArrayList<>(encrypted.size());
    for (CryptoItem item : encrypted) {
      AuthenticateAction action =
          item.action() == CryptoAction.DO_NOTHING
              ? AuthenticateAction.DO_NOT_SIGN
              : AuthenticateAction.SIGN;
      auth.add(new AuthItem(item.key(), item.data(), action));
    }
    return auth;
  }

  private static EncryptionMaterials encryptionMaterials() {
    return new EncryptionMaterials(
        DATA_KEY,
        SUITE,
        Collections.singletonList(
            new EncryptedDataKey(
                "prov".getBytes(StandardCharsets.UTF_8), new byte[0], new byte[] {1, 2, 3})),
        Collections.emptyMap(),
        Collections.emptySet(),
        Collections.singletonList(SIGNING_KEY),
        null);
  }

  private static DecryptionMaterials decryptionMaterials() {
    return new DecryptionMaterials(DATA_KEY, SUITE, Collections.emptyMap(), SIGNING_KEY, null);
  }

  private static byte[] filled(byte value, int length) {
    byte[] out = new byte[length];
    Arrays.fill(out, value);
    return out;
  }
}
