// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.wire;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.crypto.CanonicalPath;
import software.amazon.cryptography.structuredencryption.crypto.CanonicalPathComparator;
import software.amazon.cryptography.structuredencryption.exceptions.InternalException;
import software.amazon.cryptography.structuredencryption.exceptions.ValidationException;
import software.amazon.cryptography.structuredencryption.exceptions.VerificationFailedException;
import software.amazon.cryptography.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.structuredencryption.internal.CanonicalAuthField;
import software.amazon.cryptography.structuredencryption.internal.CanonicalField;
import software.amazon.cryptography.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.structuredencryption.internal.Path;

/**
 * Canonicalization and legend resolution (Canonize.dfy {@code ForEncrypt}, {@code ForDecrypt},
 * {@code ResolveLegend}). Both directions assign each field its canonical path and sort by those
 * bytes; decrypt then re-derives each field's crypto action from the stored header legend, walked
 * over the signed fields in canonical order.
 */
public final class Canonize {

  private static final Comparator<byte[]> BY_CANONICAL_PATH = new CanonicalPathComparator();
  private static final int MAX_LEGEND_LENGTH = 0xFFFF;

  private Canonize() {}

  public static List<CanonicalField> forEncrypt(String namespace, List<CryptoItem> fields) {
    for (CryptoItem field : fields) {
      requireValidPath(field.key());
    }
    List<CanonicalField> canonical = new ArrayList<>(fields.size());
    for (CryptoItem field : fields) {
      canonical.add(
          new CanonicalField(
              CanonicalPath.canonicalPath(namespace, field.key()),
              field.key(),
              field.data(),
              field.action()));
    }
    canonical.sort(Comparator.comparing(CanonicalField::canonicalPath, BY_CANONICAL_PATH));
    return canonical;
  }

  public static List<CanonicalField> forDecrypt(
      String namespace, List<AuthItem> fields, byte[] legend) {
    for (AuthItem field : fields) {
      requireValidPath(field.key());
    }
    List<CanonicalAuthField> canonical = new ArrayList<>(fields.size());
    for (AuthItem field : fields) {
      canonical.add(
          new CanonicalAuthField(
              CanonicalPath.canonicalPath(namespace, field.key()),
              field.key(),
              field.data(),
              field.action()));
    }
    canonical.sort(Comparator.comparing(CanonicalAuthField::canonicalPath, BY_CANONICAL_PATH));
    return resolveLegend(canonical, legend);
  }

  // A DO_NOT_SIGN field becomes DO_NOTHING and consumes no legend byte; each
  // SIGN field consumes the next legend byte. A count mismatch either way means
  // the schema no longer matches what was stored.
  static List<CanonicalField> resolveLegend(List<CanonicalAuthField> sorted, byte[] legend) {
    List<CanonicalField> resolved = new ArrayList<>(sorted.size());
    int legendPosition = 0;
    for (CanonicalAuthField field : sorted) {
      CryptoAction action;
      if (field.action() == AuthenticateAction.DO_NOT_SIGN) {
        action = CryptoAction.DO_NOTHING;
      } else {
        if (legendPosition >= legend.length) {
          throw VerificationFailedException.builder()
              .message("Schema changed : something that was unsigned is now signed.")
              .build();
        }
        action = legendToAction(legend[legendPosition]);
        legendPosition++;
      }
      resolved.add(
          new CanonicalField(field.canonicalPath(), field.originalKey(), field.data(), action));
    }
    if (legendPosition != legend.length) {
      throw VerificationFailedException.builder()
          .message("Schema changed : something that was signed is now unsigned.")
          .build();
    }
    return resolved;
  }

  static CryptoAction legendToAction(byte legendByte) {
    if (legendByte == Header.ENCRYPT_AND_SIGN_LEGEND) {
      return CryptoAction.ENCRYPT_AND_SIGN;
    }
    if (legendByte == Header.SIGN_AND_INCLUDE_LEGEND) {
      return CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT;
    }
    return CryptoAction.SIGN_ONLY;
  }

  public static List<CryptoItem> unCanon(List<CanonicalField> fields) {
    List<CryptoItem> result = new ArrayList<>(fields.size());
    for (CanonicalField field : fields) {
      result.add(new CryptoItem(field.originalKey(), field.data(), field.action()));
    }
    return result;
  }

  // The inverse of legend resolution: one e/c/s byte per signed field, in
  // canonical order, none for DO_NOTHING (Header.dfy MakeLegend). The header stores
  // the legend length as a UInt16, so a longer legend is rejected, not truncated.
  public static byte[] makeLegend(List<CanonicalField> sortedFields) {
    ByteArrayOutputStream legend = new ByteArrayOutputStream();
    for (CanonicalField field : sortedFields) {
      if (field.action() != CryptoAction.DO_NOTHING) {
        if (legend.size() == MAX_LEGEND_LENGTH) {
          throw ValidationException.builder().message("Legend Too Long.").build();
        }
        legend.write(actionToLegend(field.action()));
      }
    }
    return legend.toByteArray();
  }

  private static byte actionToLegend(CryptoAction action) {
    switch (action) {
      case ENCRYPT_AND_SIGN:
        return Header.ENCRYPT_AND_SIGN_LEGEND;
      case SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT:
        return Header.SIGN_AND_INCLUDE_LEGEND;
      case SIGN_ONLY:
        return Header.SIGN_ONLY_LEGEND;
      case DO_NOTHING:
        throw InternalException.builder().message("DO_NOTHING has no legend byte").build();
      default:
        throw InternalException.builder().message("Unknown crypto action " + action).build();
    }
  }

  private static void requireValidPath(Path path) {
    for (String segment : path.segments()) {
      if (!StandardCharsets.UTF_8.newEncoder().canEncode(segment)) {
        throw ValidationException.builder().message("Invalid Paths").build();
      }
    }
  }
}
