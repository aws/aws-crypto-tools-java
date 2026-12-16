// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto.FieldKeyDerivation.FieldKey;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto.FieldKeyDerivation;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto.Hkdf;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.crypto.TerminalCryptor;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AlgorithmSuite;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CanonicalField;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.DecryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.EncryptionMaterials;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.ParsedHeader;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Path;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.Canonize;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.Footer;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.Header;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.PartialHeader;

/**
 * The StructuredEncryption path operations ({@code EncryptPathStructure} and
 * {@code DecryptPathStructure} in AwsCryptographyDbEncryptionSdkStructuredEncryptionOperations.dfy). Callers
 * supply resolved materials (a data key, suite descriptor, EDKs, signing keys);
 * the CMM and the V2 encryption-context CMM wrapping live at the seam above this
 * class, so the pipeline itself has no MPL dependency.
 *
 * <p>Both operations canonicalize and sort the fields, derive per-field keys
 * from a single HKDF root, and bind everything with a committed header and a
 * signed footer. Encrypt appends the reserved header and footer fields; decrypt
 * verifies then strips them.
 *
 * <p>Every canonical path starts with the {@code namespace}, which binds each field
 * to the store that owns it. Dafny calls it the table name; the DB-ESDK passes the
 * logical table name.
 */
public final class StructuredEncryptionClient {

  private static final byte[] BYTES_TYPE_ID = { (byte) 0xFF, (byte) 0xFF };
  private static final byte[] COMMIT_KEY_LABEL =
    "AWS_DBE_COMMIT_KEY".getBytes(StandardCharsets.US_ASCII);
  private static final int MESSAGE_ID_LENGTH = 32;
  private static final Path HEADER_PATH = Path.ofAttribute("aws_dbe_head");
  private static final Path FOOTER_PATH = Path.ofAttribute("aws_dbe_foot");

  private static final SecureRandom RANDOM = new SecureRandom();

  private StructuredEncryptionClient() {}

  public static PathStructureOutput encryptPathStructure(
    String namespace,
    List<CryptoItem> plaintext,
    EncryptionMaterials materials
  ) {
    requireAtLeastOneSignedField(plaintext);
    requireNoReservedPaths(plaintext);
    requireNoDuplicatePaths(plaintext);
    requireValidNamespace(namespace);

    List<CanonicalField> canonical = Canonize.forEncrypt(namespace, plaintext);
    requireUsableEncryptionMaterials(materials);
    AlgorithmSuite suite = materials.algorithmSuite();
    byte[] dataKey = materials.plaintextDataKey();
    byte[] messageId = randomMessageId();

    byte[] fieldRootKey = FieldKeyDerivation.fieldRootKey(
      suite.keyDerivationHmac(),
      dataKey,
      messageId,
      suite.encryptionKeyLength()
    );
    byte[] commitKey = Hkdf.deriveKey(
      suite.commitmentHmac(),
      null,
      dataKey,
      commitKeyInfo(messageId),
      suite.commitmentKeyLength()
    );

    Map<String, byte[]> storedEncryptionContext = storedEncryptionContext(
      materials
    );
    requireStorableDataKeys(materials.encryptedDataKeys());
    PartialHeader header = new PartialHeader(
      versionFromSchema(canonical),
      suite.flavor(),
      messageId,
      Canonize.makeLegend(canonical),
      storedEncryptionContext,
      materials.encryptedDataKeys()
    );
    byte[] headerBytes = Header.serializeWithCommitment(
      header,
      commitKey,
      suite.commitmentHmac()
    );

    List<CanonicalField> encrypted = encryptFields(canonical, fieldRootKey);

    byte[] canonicalHash = Footer.canonicalHash(
      headerBytes,
      materials.encryptionContext(),
      encrypted
    );
    List<byte[]> recipientTags = new ArrayList<>(
      materials.symmetricSigningKeys().size()
    );
    for (byte[] signingKey : materials.symmetricSigningKeys()) {
      recipientTags.add(
        Footer.recipientTag(
          suite.symmetricSignatureHmac(),
          signingKey,
          canonicalHash
        )
      );
    }
    Optional<byte[]> signature = suite.hasEcdsaSignature()
      ? Optional.of(Footer.sign(materials.signingKey().get(), canonicalHash))
      : Optional.empty();

    List<CryptoItem> result = new ArrayList<>(Canonize.unCanon(encrypted));
    result.add(
      new CryptoItem(
        HEADER_PATH,
        new Terminal(headerBytes, BYTES_TYPE_ID.clone()),
        CryptoAction.DO_NOTHING
      )
    );
    result.add(
      new CryptoItem(
        FOOTER_PATH,
        Footer.makeTerminal(recipientTags, signature),
        CryptoAction.DO_NOTHING
      )
    );

    ParsedHeader parsedHeader = new ParsedHeader(
      suite,
      materials.encryptedDataKeys(),
      storedEncryptionContext,
      materials.encryptionContext()
    );
    return new PathStructureOutput(result, parsedHeader);
  }

  public static PathStructureOutput decryptPathStructure(
    String namespace,
    List<AuthItem> encrypted,
    DecryptionMaterials materials
  ) {
    byte[] headerBytes = reservedFieldValue(encrypted, HEADER_PATH, "header");
    byte[] footerBytes = reservedFieldValue(encrypted, FOOTER_PATH, "footer");
    PartialHeader header = Header.deserialize(headerBytes);
    requireValidNamespace(namespace);

    List<CanonicalField> canonical = Canonize.forDecrypt(
      namespace,
      encrypted,
      header.legend()
    );
    requireUsableDecryptionMaterials(materials);
    AlgorithmSuite suite = materials.algorithmSuite();
    byte[] dataKey = materials.plaintextDataKey();

    byte[] commitKey = Hkdf.deriveKey(
      suite.commitmentHmac(),
      null,
      dataKey,
      commitKeyInfo(header.messageId()),
      suite.commitmentKeyLength()
    );
    Header.verifyCommitment(commitKey, headerBytes, suite.commitmentHmac());

    Footer.Parsed footer = Footer.deserialize(
      footerBytes,
      suite.hasEcdsaSignature()
    );
    byte[] canonicalHash = Footer.canonicalHash(
      headerBytes,
      materials.encryptionContext(),
      canonical
    );
    Footer.validate(
      footer,
      canonicalHash,
      header.dataKeys().size(),
      suite.symmetricSignatureHmac(),
      materials.symmetricSigningKey(),
      suite.hasEcdsaSignature(),
      materials.verificationKey()
    );

    byte[] fieldRootKey = FieldKeyDerivation.fieldRootKey(
      suite.keyDerivationHmac(),
      dataKey,
      header.messageId(),
      suite.encryptionKeyLength()
    );
    List<CanonicalField> decrypted = decryptFields(canonical, fieldRootKey);

    List<CryptoItem> result = new ArrayList<>();
    for (CryptoItem item : Canonize.unCanon(decrypted)) {
      if (!isReservedPath(item.key())) {
        result.add(item);
      }
    }

    ParsedHeader parsedHeader = new ParsedHeader(
      suite,
      header.dataKeys(),
      header.encryptionContext(),
      materials.encryptionContext()
    );
    return new PathStructureOutput(result, parsedHeader);
  }

  /** Resolve each field's crypto action from a serialized header's legend; no crypto. */
  public static List<CryptoItem> resolveAuthActions(
    String namespace,
    List<AuthItem> authActions,
    byte[] headerBytes
  ) {
    PartialHeader header = Header.deserialize(headerBytes);
    // Before the caller asks the CMM for materials, as Dafny checks it before
    // DecryptMaterials (Operations.dfy:104,1131).
    requireValidNamespace(namespace);
    return Canonize.unCanon(
      Canonize.forDecrypt(namespace, authActions, header.legend())
    );
  }

  /**
   * Map form of {@link #encryptPathStructure}: the plaintext and crypto-action
   * maps must cover the same keys. The returned map includes the reserved
   * header and footer fields.
   */
  public static MapStructureOutput encryptStructure(
    String namespace,
    Map<String, Terminal> plaintextStructure,
    Map<String, CryptoAction> cryptoSchema,
    EncryptionMaterials materials
  ) {
    if (!plaintextStructure.keySet().equals(cryptoSchema.keySet())) {
      throw ValidationException
        .builder()
        .message("Crypto Keys don't match.")
        .build();
    }
    List<CryptoItem> items = new ArrayList<>(plaintextStructure.size());
    for (Map.Entry<String, Terminal> entry : plaintextStructure.entrySet()) {
      items.add(
        new CryptoItem(
          Path.ofAttribute(entry.getKey()),
          entry.getValue(),
          cryptoSchema.get(entry.getKey())
        )
      );
    }
    PathStructureOutput output = encryptPathStructure(
      namespace,
      items,
      materials
    );
    return new MapStructureOutput(
      toStructuredDataMap(output.structure()),
      toCryptoSchema(output.structure()),
      output.parsedHeader()
    );
  }

  /**
   * Map form of {@link #decryptPathStructure}: the encrypted-structure and
   * authenticate-schema maps must cover the same keys, so the caller's schema
   * must include the reserved header and footer keys. The returned map has them
   * stripped.
   */
  public static MapStructureOutput decryptStructure(
    String namespace,
    Map<String, Terminal> encryptedStructure,
    Map<String, AuthenticateAction> authenticateSchema,
    DecryptionMaterials materials
  ) {
    if (!encryptedStructure.keySet().equals(authenticateSchema.keySet())) {
      throw ValidationException
        .builder()
        .message("DecryptStructure requires encryptedStructure and authenticateSchema have the same keys.")
        .build();
    }
    List<AuthItem> items = new ArrayList<>(encryptedStructure.size());
    for (Map.Entry<String, Terminal> entry : encryptedStructure.entrySet()) {
      items.add(
        new AuthItem(
          Path.ofAttribute(entry.getKey()),
          entry.getValue(),
          authenticateSchema.get(entry.getKey())
        )
      );
    }
    PathStructureOutput output = decryptPathStructure(
      namespace,
      items,
      materials
    );
    return new MapStructureOutput(
      toStructuredDataMap(output.structure()),
      toCryptoSchema(output.structure()),
      output.parsedHeader()
    );
  }

  private static Map<String, Terminal> toStructuredDataMap(
    List<CryptoItem> items
  ) {
    Map<String, Terminal> structuredData = new LinkedHashMap<>();
    for (CryptoItem item : items) {
      String key = item.key().segments().get(0);
      if (structuredData.put(key, item.data()) != null) {
        throw InternalException
          .builder()
          .message("Duplicate Key " + key)
          .build();
      }
    }
    return structuredData;
  }

  // The crypto-schema half of UnBuildCryptoMap: every authenticated field (any
  // action but DO_NOTHING, per Util.IsAuthAttr) keyed to its Crypto Action. The
  // reserved header/footer are DO_NOTHING, so they never appear here. Duplicate
  // keys are already rejected by toStructuredDataMap over the same list.
  private static Map<String, CryptoAction> toCryptoSchema(
    List<CryptoItem> items
  ) {
    Map<String, CryptoAction> schema = new LinkedHashMap<>();
    for (CryptoItem item : items) {
      if (item.action() != CryptoAction.DO_NOTHING) {
        schema.put(item.key().segments().get(0), item.action());
      }
    }
    return schema;
  }

  private static List<CanonicalField> encryptFields(
    List<CanonicalField> canonical,
    byte[] fieldRootKey
  ) {
    List<CanonicalField> out = new ArrayList<>(canonical.size());
    int offset = 0;
    for (CanonicalField field : canonical) {
      if (field.action() == CryptoAction.ENCRYPT_AND_SIGN) {
        FieldKey fieldKey = FieldKeyDerivation.fieldKey(fieldRootKey, offset++);
        Terminal encrypted = TerminalCryptor.encrypt(
          fieldKey,
          field.canonicalPath(),
          field.data()
        );
        out.add(
          new CanonicalField(
            field.canonicalPath(),
            field.originalKey(),
            encrypted,
            field.action()
          )
        );
      } else {
        out.add(field);
      }
    }
    return out;
  }

  private static List<CanonicalField> decryptFields(
    List<CanonicalField> canonical,
    byte[] fieldRootKey
  ) {
    List<CanonicalField> out = new ArrayList<>(canonical.size());
    int offset = 0;
    for (CanonicalField field : canonical) {
      if (field.action() == CryptoAction.ENCRYPT_AND_SIGN) {
        FieldKey fieldKey = FieldKeyDerivation.fieldKey(fieldRootKey, offset++);
        Terminal plaintext = TerminalCryptor.decrypt(
          fieldKey,
          field.canonicalPath(),
          field.data()
        );
        out.add(
          new CanonicalField(
            field.canonicalPath(),
            field.originalKey(),
            plaintext,
            field.action()
          )
        );
      } else {
        out.add(field);
      }
    }
    return out;
  }

  private static int versionFromSchema(List<CanonicalField> fields) {
    for (CanonicalField field : fields) {
      if (
        field.action() == CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT
      ) {
        return 2;
      }
    }
    return 1;
  }

  private static Map<String, byte[]> storedEncryptionContext(
    EncryptionMaterials materials
  ) {
    Map<String, byte[]> stored = new LinkedHashMap<>();
    for (Map.Entry<String, byte[]> entry : materials
      .encryptionContext()
      .entrySet()) {
      if (!materials.requiredEncryptionContextKeys().contains(entry.getKey())) {
        stored.put(entry.getKey(), entry.getValue());
      }
    }
    return stored;
  }

  private static byte[] commitKeyInfo(byte[] messageId) {
    byte[] info = new byte[COMMIT_KEY_LABEL.length + messageId.length];
    System.arraycopy(COMMIT_KEY_LABEL, 0, info, 0, COMMIT_KEY_LABEL.length);
    System.arraycopy(
      messageId,
      0,
      info,
      COMMIT_KEY_LABEL.length,
      messageId.length
    );
    return info;
  }

  private static byte[] randomMessageId() {
    byte[] messageId = new byte[MESSAGE_ID_LENGTH];
    RANDOM.nextBytes(messageId);
    return messageId;
  }

  private static byte[] reservedFieldValue(
    List<AuthItem> fields,
    Path reservedPath,
    String name
  ) {
    for (AuthItem field : fields) {
      if (field.key().segments().equals(reservedPath.segments())) {
        return field.data().value();
      }
    }
    throw MalformedHeaderOrFooterException
      .builder()
      .message("Structured data is missing the required " + name + " field.")
      .build();
  }

  private static boolean isReservedPath(Path path) {
    return (
      path.segments().equals(HEADER_PATH.segments()) ||
      path.segments().equals(FOOTER_PATH.segments())
    );
  }

  private static void requireAtLeastOneSignedField(List<CryptoItem> plaintext) {
    for (CryptoItem field : plaintext) {
      if (field.action() != CryptoAction.DO_NOTHING) {
        return;
      }
    }
    throw ValidationException
      .builder()
      .message(
        "At least one field in the Crypto Schema must be ENCRYPT_AND_SIGN, " +
        "SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT or SIGN_ONLY."
      )
      .build();
  }

  private static void requireNoReservedPaths(List<CryptoItem> plaintext) {
    for (CryptoItem field : plaintext) {
      if (isReservedPath(field.key())) {
        throw ValidationException
          .builder()
          .message("The paths aws_dbe_head and aws_dbe_foot are reserved.")
          .build();
      }
    }
  }

  private static void requireNoDuplicatePaths(List<CryptoItem> plaintext) {
    Set<List<String>> seen = new HashSet<>();
    for (CryptoItem field : plaintext) {
      if (!seen.add(field.key().segments())) {
        throw ValidationException
          .builder()
          .message("Duplicate Paths")
          .build();
      }
    }
  }

  // In Dafny's order: Operations.dfy:245,251,832.
  private static void requireUsableEncryptionMaterials(
    EncryptionMaterials materials
  ) {
    if (
      materials.plaintextDataKey() == null ||
      materials.encryptedDataKeys().isEmpty()
    ) {
      throw invalidMaterials("Encryption material has no key");
    }
    if (materials.algorithmSuite() == null) {
      throw invalidMaterials("Invalid Algorithm Suite");
    }
    if (!Header.isValidEncryptionContext(materials.encryptionContext())) {
      throw invalidMaterials("Bad encryption context");
    }
  }

  // In Dafny's order: Operations.dfy:1211,1212,1227.
  private static void requireUsableDecryptionMaterials(
    DecryptionMaterials materials
  ) {
    if (!Header.isValidEncryptionContext(materials.encryptionContext())) {
      throw invalidMaterials("Bad encryption context");
    }
    if (materials.plaintextDataKey() == null) {
      throw invalidMaterials("Encryption material has no key");
    }
    if (materials.algorithmSuite() == null) {
      throw invalidMaterials("Invalid Algorithm Suite");
    }
  }

  // Header.dfy:271-272. The other checks there follow from the ones above: the encryption context
  // and the suite are already valid, and a data key is already present.
  private static void requireStorableDataKeys(List<EncryptedDataKey> dataKeys) {
    if (dataKeys.size() >= 256) {
      throw invalidMaterials("Too many data keys.");
    }
    for (EncryptedDataKey dataKey : dataKeys) {
      if (!Header.isValidDataKey(dataKey)) {
        throw invalidMaterials("Invalid Data Key");
      }
    }
  }

  private static InvalidMaterialsException invalidMaterials(String message) {
    return InvalidMaterialsException.builder().message(message).build();
  }

  private static void requireValidNamespace(String namespace) {
    if (!StandardCharsets.UTF_8.newEncoder().canEncode(namespace)) {
      throw ValidationException
        .builder()
        .message("Bad Table Name")
        .build();
    }
  }
}
