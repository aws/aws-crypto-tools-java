// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.crypto.CanonicalPath;
import software.amazon.cryptography.structuredencryption.exceptions.ValidationException;
import software.amazon.cryptography.structuredencryption.exceptions.VerificationFailedException;
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.structuredencryption.internal.CanonicalAuthField;
import software.amazon.cryptography.structuredencryption.internal.CanonicalField;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.Path;
import software.amazon.cryptography.structuredencryption.internal.Terminal;

class CanonizeTest {

  private static final byte ENCRYPT = 0x65; // 'e'
  private static final byte SIGN_ONLY = 0x73; // 's'
  private static final Terminal TERMINAL = new Terminal(new byte[] {1}, new byte[] {0, 1});

  @Test
  void forEncryptAssignsCanonicalPathAndSortsLengthMajor() {
    List<CryptoItem> input =
        Arrays.asList(
            crypto("zz", CryptoAction.SIGN_ONLY),
            crypto("aa", CryptoAction.ENCRYPT_AND_SIGN),
            crypto("aaa", CryptoAction.DO_NOTHING));

    List<CanonicalField> result = Canonize.forEncrypt("name", input);

    // Length-major: "aa" and "zz" (2 chars) before "aaa" (3 chars).
    assertEquals(
        Arrays.asList("aa", "zz", "aaa"),
        result.stream()
            .map(field -> field.originalKey().segments().get(0))
            .collect(Collectors.toList()));
    assertArrayEquals(
        CanonicalPath.canonicalPath("name", Path.ofAttribute("aa")), result.get(0).canonicalPath());
    assertEquals(CryptoAction.ENCRYPT_AND_SIGN, result.get(0).action());
  }

  @Test
  void forEncryptRejectsUnencodablePath() {
    List<CryptoItem> input =
        Collections.singletonList(
            new CryptoItem(
                Path.ofAttribute("\ud800"), TERMINAL, CryptoAction.SIGN_ONLY)); // lone surrogate

    ValidationException thrown =
        assertThrows(ValidationException.class, () -> Canonize.forEncrypt("name", input));
    assertEquals("Invalid Paths", thrown.getMessage());
  }

  @Test
  void resolveLegendMapsSignedFieldsAndSkipsUnsigned() {
    List<CanonicalAuthField> sorted =
        Arrays.asList(
            auth("a", AuthenticateAction.SIGN),
            auth("b", AuthenticateAction.DO_NOT_SIGN),
            auth("c", AuthenticateAction.SIGN));

    List<CanonicalField> resolved = Canonize.resolveLegend(sorted, new byte[] {ENCRYPT, SIGN_ONLY});

    assertEquals(
        Arrays.asList(
            CryptoAction.ENCRYPT_AND_SIGN, CryptoAction.DO_NOTHING, CryptoAction.SIGN_ONLY),
        resolved.stream().map(CanonicalField::action).collect(Collectors.toList()));
  }

  @Test
  void resolveLegendRejectsTooFewLegendBytes() {
    List<CanonicalAuthField> sorted =
        Arrays.asList(auth("a", AuthenticateAction.SIGN), auth("b", AuthenticateAction.SIGN));

    VerificationFailedException thrown =
        assertThrows(
            VerificationFailedException.class,
            () -> Canonize.resolveLegend(sorted, new byte[] {ENCRYPT}));
    assertEquals(
        "Schema changed : something that was unsigned is now signed.", thrown.getMessage());
  }

  @Test
  void resolveLegendRejectsTooManyLegendBytes() {
    List<CanonicalAuthField> sorted = Collections.singletonList(auth("a", AuthenticateAction.SIGN));

    VerificationFailedException thrown =
        assertThrows(
            VerificationFailedException.class,
            () -> Canonize.resolveLegend(sorted, new byte[] {ENCRYPT, SIGN_ONLY}));
    assertEquals(
        "Schema changed : something that was signed is now unsigned.", thrown.getMessage());
  }

  @Test
  void forDecryptCanonicalizesSortsAndResolves() {
    List<AuthItem> input =
        Arrays.asList(
            new AuthItem(Path.ofAttribute("zz"), TERMINAL, AuthenticateAction.SIGN),
            new AuthItem(Path.ofAttribute("aa"), TERMINAL, AuthenticateAction.SIGN));

    // Sorted order is aa, zz; legend bytes apply in that order.
    List<CanonicalField> result =
        Canonize.forDecrypt("name", input, new byte[] {ENCRYPT, SIGN_ONLY});

    assertEquals(
        Arrays.asList("aa", "zz"),
        result.stream()
            .map(field -> field.originalKey().segments().get(0))
            .collect(Collectors.toList()));
    assertEquals(
        Arrays.asList(CryptoAction.ENCRYPT_AND_SIGN, CryptoAction.SIGN_ONLY),
        result.stream().map(CanonicalField::action).collect(Collectors.toList()));
  }

  // Header.dfy MakeLegend2: the legend length is a UInt16, so 65535 signed fields is the most a
  // legend holds and one more fails with "Legend Too Long." instead of a truncated length.
  @Test
  void makeLegendAcceptsAtMost65535SignedFields() {
    CanonicalField signed =
        new CanonicalField(
            CanonicalPath.canonicalPath("name", Path.ofAttribute("aa")),
            Path.ofAttribute("aa"),
            TERMINAL,
            CryptoAction.SIGN_ONLY);
    CanonicalField unsigned =
        new CanonicalField(
            CanonicalPath.canonicalPath("name", Path.ofAttribute("bb")),
            Path.ofAttribute("bb"),
            TERMINAL,
            CryptoAction.DO_NOTHING);
    List<CanonicalField> fields = new ArrayList<>(Collections.nCopies(65535, signed));
    fields.add(unsigned);
    assertEquals(65535, Canonize.makeLegend(fields).length);

    fields.add(signed);
    ValidationException thrown =
        assertThrowsExactly(ValidationException.class, () -> Canonize.makeLegend(fields));
    assertEquals("Legend Too Long.", thrown.getMessage());
  }

  @Test
  void unCanonRecoversOriginalKeyDataAndAction() {
    CanonicalField field =
        new CanonicalField(
            CanonicalPath.canonicalPath("name", Path.ofAttribute("aa")),
            Path.ofAttribute("aa"),
            TERMINAL,
            CryptoAction.SIGN_ONLY);

    List<CryptoItem> result = Canonize.unCanon(Collections.singletonList(field));

    assertEquals(1, result.size());
    assertEquals(Collections.singletonList("aa"), result.get(0).key().segments());
    assertArrayEquals(TERMINAL.value(), result.get(0).data().value());
    assertEquals(CryptoAction.SIGN_ONLY, result.get(0).action());
  }

  private static CryptoItem crypto(String key, CryptoAction action) {
    return new CryptoItem(Path.ofAttribute(key), TERMINAL, action);
  }

  private static CanonicalAuthField auth(String key, AuthenticateAction action) {
    return new CanonicalAuthField(
        CanonicalPath.canonicalPath("name", Path.ofAttribute(key)),
        Path.ofAttribute(key),
        TERMINAL,
        action);
  }
}
