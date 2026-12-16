// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.wire;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import software.amazon.cryptography.structuredencryption.crypto.ConstantTime;
import software.amazon.cryptography.structuredencryption.exceptions.InternalException;
import software.amazon.cryptography.structuredencryption.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.structuredencryption.exceptions.SecurityProviderException;
import software.amazon.cryptography.structuredencryption.exceptions.VerificationFailedException;
import software.amazon.cryptography.structuredencryption.internal.CanonicalField;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.structuredencryption.internal.Terminal;

/**
 * Builds and verifies the footer (Footer.dfy {@code CreateFooter}, {@code validate}). The
 * footer terminal value is the recipient tags (one 48-byte HMAC per encrypted
 * data key, in signing-key order) followed by an optional 103-byte ECDSA
 * signature. Both are computed over the canonical hash — SHA-384 of the
 * canonical record (full header, then the encryption context as AAD, then each
 * signed field's canonical form in canonical-path order).
 *
 * <p>The signature is P-384. The DB-ESDK requires it to be exactly 103 bytes;
 * DER-encoded ECDSA signatures vary in length, so signing re-signs until it
 * produces a 103-byte encoding (equivalent to the reference's negate-s trick —
 * both yield a valid 103-byte signature, and ECDSA signing is randomized, so
 * neither is byte-reproducible). Because the caller supplies the canonical hash
 * and the MPL performs its own SHA-384 before signing, {@code SHA384withECDSA}
 * over the canonical hash reproduces the MPL's sign/verify exactly.
 */
public final class Footer {

  static final int RECIPIENT_TAG_SIZE = 48;
  static final int SIGNATURE_SIZE = 103;

  private static final byte[] ENCRYPTED =
    "ENCRYPTED".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] PLAINTEXT =
    "PLAINTEXT".getBytes(StandardCharsets.US_ASCII);
  private static final int TYPE_ID_LENGTH = 2;
  private static final int MAX_SIGN_ATTEMPTS = 256;

  private Footer() {}

  /** A parsed footer: the recipient tags and, if the suite signs, the signature. */
  public static final class Parsed {
    private final List<byte[]> recipientTags;
    private final Optional<byte[]> signature;

    public Parsed(List<byte[]> recipientTags, Optional<byte[]> signature) {
      this.recipientTags = recipientTags;
      this.signature = signature;
    }

    public List<byte[]> recipientTags() {
      return recipientTags;
    }

    public Optional<byte[]> signature() {
      return signature;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Parsed)) {
        return false;
      }
      Parsed that = (Parsed) other;
      return Objects.equals(recipientTags, that.recipientTags) && Objects.equals(signature, that.signature);
    }

    @Override
    public int hashCode() {
      return Objects.hash(recipientTags, signature);
    }

    @Override
    public String toString() {
      return "Parsed[recipientTags=" + recipientTags + ", signature=" + signature + "]";
    }
  }

  public static byte[] canonicalRecord(
    byte[] header,
    Map<String, byte[]> encryptionContext,
    List<CanonicalField> fields
  ) {
    byte[] aad = Header.serializeContext(encryptionContext);
    ByteWriter writer = new ByteWriter()
      .writeBytes(header)
      .writeUint64(aad.length)
      .writeBytes(aad);
    for (CanonicalField field : fields) {
      if (field.action() != CryptoAction.DO_NOTHING) {
        writer.writeBytes(canonicalField(field));
      }
    }
    return writer.toByteArray();
  }

  static byte[] canonicalField(CanonicalField field) {
    Terminal data = field.data();
    if (field.action() == CryptoAction.ENCRYPT_AND_SIGN) {
      // The value already begins with the 2-byte original type id, so the
      // recorded length is value length minus those two bytes.
      if (data.value().length < TYPE_ID_LENGTH) {
        throw VerificationFailedException
          .builder()
          .message("Bad length.")
          .build();
      }
      return new ByteWriter()
        .writeBytes(field.canonicalPath())
        .writeUint64(data.value().length - TYPE_ID_LENGTH)
        .writeBytes(ENCRYPTED)
        .writeBytes(data.value())
        .toByteArray();
    }
    return new ByteWriter()
      .writeBytes(field.canonicalPath())
      .writeUint64(data.value().length)
      .writeBytes(PLAINTEXT)
      .writeBytes(data.typeId())
      .writeBytes(data.value())
      .toByteArray();
  }

  public static byte[] canonicalHash(
    byte[] header,
    Map<String, byte[]> encryptionContext,
    List<CanonicalField> fields
  ) {
    return sha384(canonicalRecord(header, encryptionContext, fields));
  }

  public static byte[] recipientTag(
    String hmacAlgorithm,
    byte[] symmetricSigningKey,
    byte[] canonicalHash
  ) {
    byte[] tag = hmac(hmacAlgorithm, symmetricSigningKey, canonicalHash);
    if (tag.length != RECIPIENT_TAG_SIZE) {
      throw InternalException
        .builder()
        .message("Bad hash length")
        .build();
    }
    return tag;
  }

  public static byte[] sign(PrivateKey signingKey, byte[] canonicalHash) {
    try {
      Signature signer = Signature.getInstance("SHA384withECDSA");
      signer.initSign(signingKey, new SecureRandom());
      for (int attempt = 0; attempt < MAX_SIGN_ATTEMPTS; attempt++) {
        signer.update(canonicalHash);
        byte[] signature = signer.sign();
        if (signature.length == SIGNATURE_SIZE) {
          return signature;
        }
      }
      throw InternalException
        .builder()
        .message("Could not produce a " + SIGNATURE_SIZE + "-byte signature.")
        .build();
    } catch (GeneralSecurityException failed) {
      throw SecurityProviderException
        .builder()
        .message(failed.getMessage())
        .cause(failed)
        .build();
    }
  }

  public static boolean verifySignature(
    PublicKey verificationKey,
    byte[] canonicalHash,
    byte[] signature
  ) {
    try {
      Signature verifier = Signature.getInstance("SHA384withECDSA");
      verifier.initVerify(verificationKey);
      verifier.update(canonicalHash);
      return verifier.verify(signature);
    } catch (SignatureException malformedOrWrong) {
      return false;
    } catch (GeneralSecurityException failed) {
      throw SecurityProviderException
        .builder()
        .message(failed.getMessage())
        .cause(failed)
        .build();
    }
  }

  public static Terminal makeTerminal(
    List<byte[]> recipientTags,
    Optional<byte[]> signature
  ) {
    ByteWriter writer = new ByteWriter();
    for (byte[] tag : recipientTags) {
      writer.writeBytes(tag);
    }
    signature.ifPresent(writer::writeBytes);
    return new Terminal(
      writer.toByteArray(),
      new byte[] { (byte) 0xFF, (byte) 0xFF }
    );
  }

  public static Parsed deserialize(byte[] footerValue, boolean hasSignature) {
    int length = footerValue.length;
    if (hasSignature) {
      if (length < RECIPIENT_TAG_SIZE + SIGNATURE_SIZE) {
        throw MalformedHeaderOrFooterException
          .builder()
          .message("Footer too short.")
          .build();
      }
      if ((length - SIGNATURE_SIZE) % RECIPIENT_TAG_SIZE != 0) {
        throw MalformedHeaderOrFooterException
          .builder()
          .message("Mangled signed footer has strange size")
          .build();
      }
      int tagsLength = length - SIGNATURE_SIZE;
      return new Parsed(
        gatherTags(footerValue, tagsLength),
        Optional.of(Arrays.copyOfRange(footerValue, tagsLength, length))
      );
    }
    if (length % RECIPIENT_TAG_SIZE != 0) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message("Mangled unsigned footer has strange size")
        .build();
    }
    if (length < RECIPIENT_TAG_SIZE) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message("Footer too short.")
        .build();
    }
    return new Parsed(gatherTags(footerValue, length), Optional.empty());
  }

  public static void validate(
    Parsed footer,
    byte[] canonicalHash,
    int encryptedDataKeyCount,
    String hmacAlgorithm,
    byte[] symmetricSigningKey,
    boolean suiteHasEcdsa,
    Supplier<PublicKey> verificationKey
  ) {
    if (footer.recipientTags().size() != encryptedDataKeyCount) {
      throw MalformedHeaderOrFooterException
        .builder()
        .message(
          "There are a different number of recipient tags in the stored header " +
          "than there are in the decryption materials."
        )
        .build();
    }
    byte[] hash = hmac(hmacAlgorithm, symmetricSigningKey, canonicalHash);
    if (hash.length != RECIPIENT_TAG_SIZE) {
      throw InternalException
        .builder()
        .message("Bad hash length")
        .build();
    }
    boolean matched = false;
    for (byte[] tag : footer.recipientTags()) {
      if (ConstantTime.equals(hash, tag)) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      throw VerificationFailedException
        .builder()
        .message(
          "Signature of record does not match the signature computed when the record " +
          "was encrypted."
        )
        .build();
    }
    if (footer.signature().isPresent() != suiteHasEcdsa) {
      throw InternalException
        .builder()
        .message("Internal error. Signature both does and does not exist.")
        .build();
    }
    if (
      footer.signature().isPresent() &&
      !verifySignature(verificationKey.get(), canonicalHash, footer.signature().get())
    ) {
      throw VerificationFailedException
        .builder()
        .message("Signature did not verify")
        .build();
    }
  }

  private static List<byte[]> gatherTags(byte[] data, int tagsLength) {
    List<byte[]> tags = new ArrayList<>();
    for (int position = 0; position < tagsLength; position += RECIPIENT_TAG_SIZE) {
      tags.add(Arrays.copyOfRange(data, position, position + RECIPIENT_TAG_SIZE));
    }
    return tags;
  }

  private static byte[] sha384(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-384").digest(data);
    } catch (NoSuchAlgorithmException unavailable) {
      throw SecurityProviderException
        .builder()
        .message(unavailable.getMessage())
        .cause(unavailable)
        .build();
    }
  }

  private static byte[] hmac(String algorithm, byte[] key, byte[] message) {
    try {
      Mac mac = Mac.getInstance(algorithm);
      mac.init(new SecretKeySpec(key, algorithm));
      return mac.doFinal(message);
    } catch (GeneralSecurityException unavailable) {
      throw SecurityProviderException
        .builder()
        .message(unavailable.getMessage())
        .cause(unavailable)
        .build();
    }
  }
}
