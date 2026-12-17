// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ExceptionBuilders;
import software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.structuredencryption.wire.Header;
import software.amazon.cryptography.structuredencryption.wire.PartialHeader;

// Known values from DB-ESDK test/DynamoDbGetEncryptedDataKeyDescriptionTest.dfy (main 2c5c6d2e).
class EncryptedDataKeyDescriptionTest {

  private static final byte[] MESSAGE_ID = new byte[32];

  static {
    for (int i = 0; i < 32; i++) {
      MESSAGE_ID[i] = (byte) (i + 1);
    }
  }

  private static final EncryptedDataKey AWS_KMS =
      dataKey("aws-kms", "keyproviderInfo", new byte[] {1, 2, 3, 4, 5});
  private static final EncryptedDataKey AWS_KMS_RSA =
      dataKey("aws-kms-rsa", "keyproviderInfo", new byte[] {1, 2, 3, 4, 5});
  private static final EncryptedDataKey RAW_RSA =
      new EncryptedDataKey(utf8("raw-rsa"), new byte[] {1, 2, 3, 4, 5}, new byte[] {6, 7, 8, 9});
  // testAwsKmsHDataKey: 48 bytes of intermediate-wrapped data key, then salt, IV and branch key
  // version.
  private static final EncryptedDataKey AWS_KMS_HIERARCHY =
      dataKey(
          "aws-kms-hierarchy",
          "keyproviderInfo",
          bytes(
              64, 92, 115, 7, 85, 121, 112, 79, 69, 12, 82, 25, 67, 34, 11, 66, 93, 45, 40, 23, 90,
              61, 16, 28, 59, 114, 52, 122, 50, 23, 11, 101, 48, 53, 30, 120, 51, 74, 77, 53, 57,
              99, 53, 13, 30, 21, 109, 85, 15, 86, 47, 84, 91, 85, 87, 60, 4, 56, 67, 74, 29, 87,
              85, 106, 8, 82, 63, 114, 100, 110, 68, 58, 83, 24, 111, 41, 21, 91, 122, 61, 118, 37,
              72, 38, 67, 2, 17, 61, 17, 121, 7, 90, 117, 49, 30, 20, 89, 68, 33, 111, 107, 5, 120,
              20, 95, 78, 70, 2, 49, 84, 39, 50, 40, 40, 115, 114, 76, 18, 103, 84, 34, 123, 1, 125,
              61, 33, 13, 18, 81, 24, 53, 53, 26, 60, 52, 85, 81, 96, 85, 72));
  private static final String BRANCH_KEY_VERSION = "155b7a3d-7625-4826-4302-113d1179075a";

  private static byte[] bytes(int... values) {
    byte[] out = new byte[values.length];
    for (int i = 0; i < values.length; i++) {
      out[i] = (byte) values[i];
    }
    return out;
  }

  private static byte[] utf8(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private static EncryptedDataKey dataKey(
      String providerId, String providerInfo, byte[] ciphertext) {
    return new EncryptedDataKey(utf8(providerId), utf8(providerInfo), ciphertext);
  }

  // The Dafny test's header: the partial header followed by the message ID as the 32-byte
  // commitment.
  private static byte[] header(int flavor, EncryptedDataKey... dataKeys) {
    byte[] partial =
        Header.serialize(
            new PartialHeader(
                1,
                (byte) flavor,
                MESSAGE_ID,
                new byte[] {0x65, 0x73},
                Collections.singletonMap("abc", utf8("def")),
                Arrays.asList(dataKeys)));
    byte[] full = new byte[partial.length + MESSAGE_ID.length];
    System.arraycopy(partial, 0, full, 0, partial.length);
    System.arraycopy(MESSAGE_ID, 0, full, partial.length, MESSAGE_ID.length);
    return full;
  }

  private static Map<String, AttributeValue> item(byte[] header) {
    return Collections.singletonMap(
        "aws_dbe_head", AttributeValue.fromB(SdkBytes.fromByteArray(header)));
  }

  // TestHeaderInputAwsKmsHDataKeyCase and TestDDBItemInputAwsKmsHDataKeyCase (flavors 1 and 0).
  @Test
  void aHierarchyKeyDescribesItsBranchKeyAndVersion() {
    for (int flavor : new int[] {0, 1}) {
      for (List<EncryptedDataKeyDescription> descriptions :
          Arrays.asList(
              EncryptedDataKeyDescription.fromHeader(header(flavor, AWS_KMS_HIERARCHY)),
              EncryptedDataKeyDescription.fromItem(item(header(flavor, AWS_KMS_HIERARCHY))))) {
        assertEquals(1, descriptions.size(), "flavor " + flavor);
        EncryptedDataKeyDescription only = descriptions.get(0);
        assertEquals("aws-kms-hierarchy", only.keyProviderId(), "flavor " + flavor);
        assertTrue(only.hasAwsKmsKeyProviderId(), "flavor " + flavor);
        assertTrue(only.hasAwsKmsHierarchyKeyProviderId(), "flavor " + flavor);
        assertEquals(Optional.of("keyproviderInfo"), only.keyProviderInfo(), "flavor " + flavor);
        assertEquals(Optional.of("keyproviderInfo"), only.branchKeyId(), "flavor " + flavor);
        assertEquals(Optional.of(BRANCH_KEY_VERSION), only.branchKeyVersion(), "flavor " + flavor);
      }
    }
  }

  // TestHeaderInputAwsKmsDataKeyCase, ...AwsKmsRsa..., ...RawRsa...: every "aws-kms" ID gets its
  // provider info as both keyProviderInfo and branchKeyId (Dafny sets both), and no version; any
  // other ID gets neither. TestHeaderMultiDataKeyCase: the header's order is kept.
  @Test
  void otherKeysDescribeTheirProviderInTheHeadersOrder() {
    List<EncryptedDataKeyDescription> descriptions =
        EncryptedDataKeyDescription.fromHeader(header(1, AWS_KMS, AWS_KMS_RSA, RAW_RSA));

    assertEquals(
        Arrays.asList("aws-kms", "aws-kms-rsa", "raw-rsa"),
        descriptions.stream()
            .map(EncryptedDataKeyDescription::keyProviderId)
            .collect(Collectors.toList()));
    for (EncryptedDataKeyDescription kms : descriptions.subList(0, 2)) {
      assertTrue(kms.hasAwsKmsKeyProviderId(), kms.keyProviderId());
      assertFalse(kms.hasAwsKmsHierarchyKeyProviderId(), kms.keyProviderId());
      assertEquals(Optional.of("keyproviderInfo"), kms.keyProviderInfo(), kms.keyProviderId());
      assertEquals(Optional.of("keyproviderInfo"), kms.branchKeyId(), kms.keyProviderId());
      assertEquals(Optional.empty(), kms.branchKeyVersion(), kms.keyProviderId());
    }
    EncryptedDataKeyDescription raw = descriptions.get(2);
    assertFalse(raw.hasAwsKmsKeyProviderId());
    assertEquals(Optional.empty(), raw.keyProviderInfo());
    assertEquals(Optional.empty(), raw.branchKeyId());
    assertEquals(Optional.empty(), raw.branchKeyVersion());
  }

  // TestNoHeaderFailureCase; a header that is not binary is the other half of Dafny's one check.
  @Test
  void anItemWithoutABinaryHeaderIsRejected() {
    assertEquals(
        "Header not found in the DynamoDB item.",
        assertThrowsExactly(
                MissingEncryptionAttributesException.class,
                () ->
                    EncryptedDataKeyDescription.fromItem(
                        Collections.singletonMap("pk", AttributeValue.fromS("k"))))
            .getMessage());
    assertEquals(
        "The aws_dbe_head attribute is not a binary value.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () ->
                    EncryptedDataKeyDescription.fromItem(
                        Collections.singletonMap(
                            "aws_dbe_head", AttributeValue.fromS("not binary"))))
            .getMessage());
  }

  @Test
  void aHeaderThatDoesNotParseIsMalformed() {
    byte[] header = header(1, AWS_KMS);
    byte[] extraByte = new byte[header.length + 1];
    System.arraycopy(header, 0, extraByte, 0, header.length);

    assertEquals(
        "Serialized PartialHeader too short.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () -> EncryptedDataKeyDescription.fromHeader(new byte[3]))
            .getMessage());
    assertEquals(
        "Invalid header serialization: unexpected bytes.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () -> EncryptedDataKeyDescription.fromHeader(extraByte))
            .getMessage());
  }

  // The hierarchical keyring's ciphertext must hold the intermediate-wrapped data key (48 bytes,
  // the MPL's check) and then 44 more bytes up to the end of the branch key version.
  @Test
  void aHierarchyCiphertextTooShortForItsVersionIsRejected() {
    byte[] full = AWS_KMS_HIERARCHY.ciphertext();
    byte[] shortOfIntermediate = Arrays.copyOf(full, 47);
    byte[] shortOfVersion = Arrays.copyOf(full, 48 + 43);
    byte[] exactlyLongEnough = Arrays.copyOf(full, 48 + 44);

    assertThrowsExactly(
        ValidationException.class,
        () ->
            EncryptedDataKeyDescription.fromHeader(
                header(1, dataKey("aws-kms-hierarchy", "id", shortOfIntermediate))));
    assertEquals(
        "Incorrect ciphertext structure length.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () ->
                    EncryptedDataKeyDescription.fromHeader(
                        header(1, dataKey("aws-kms-hierarchy", "id", shortOfVersion))))
            .getMessage());
    assertEquals(
        Optional.of(BRANCH_KEY_VERSION),
        EncryptedDataKeyDescription.fromHeader(
                header(1, dataKey("aws-kms-hierarchy", "id", exactlyLongEnough)))
            .get(0)
            .branchKeyVersion());
  }

  // Dafny fails the call on bytes that are not UTF-8 where it decodes them: the provider ID always,
  // the provider info only for an "aws-kms" ID.
  @Test
  void invalidUtf8IsRejectedWhereItIsDecoded() {
    byte[] invalid = {(byte) 0xC3, (byte) 0x28};
    EncryptedDataKey badId = new EncryptedDataKey(invalid, utf8("info"), new byte[] {1});
    EncryptedDataKey badKmsInfo = new EncryptedDataKey(utf8("aws-kms"), invalid, new byte[] {1});
    EncryptedDataKey badRawInfo = new EncryptedDataKey(utf8("raw-aes"), invalid, new byte[] {1});

    // Header.dfy GetOneDataKey rejects a provider ID that is not UTF-8 while parsing.
    assertEquals(
        "Invalid UTF8 found in header.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () -> EncryptedDataKeyDescription.fromHeader(header(1, badId)))
            .getMessage());
    assertEquals(
        "An encrypted data key's key provider info is not valid UTF-8.",
        assertThrowsExactly(
                MalformedHeaderOrFooterException.class,
                () -> EncryptedDataKeyDescription.fromHeader(header(1, badKmsInfo)))
            .getMessage());
    assertEquals(
        Optional.empty(),
        EncryptedDataKeyDescription.fromHeader(header(1, badRawInfo)).get(0).keyProviderInfo());
  }

  // A read of several items re-throws a failed item's exception with the item's position.
  @Test
  void aFailureNamedByPositionKeepsTheEncryptedDataKeys() {
    List<EncryptedDataKeyDescription> keys =
        EncryptedDataKeyDescription.fromHeader(header(1, AWS_KMS, RAW_RSA));
    NoMatchingDataKeyException failure =
        NoMatchingDataKeyException.builder().message("no key").encryptedDataKeys(keys).build();

    DynamoDbEncryptionException located =
        ExceptionBuilders.located(failure, "Failed to decrypt item at index 3: ");

    assertEquals(
        keys, assertInstanceOf(NoMatchingDataKeyException.class, located).encryptedDataKeys());
  }

  @Test
  void descriptionsAreEqualExactlyWhenTheirValuesAre() {
    EncryptedDataKeyDescription kms =
        EncryptedDataKeyDescription.fromHeader(header(1, AWS_KMS)).get(0);

    assertEquals(EncryptedDataKeyDescription.fromHeader(header(0, AWS_KMS)).get(0), kms);
    assertEquals(
        EncryptedDataKeyDescription.fromHeader(header(0, AWS_KMS)).get(0).hashCode(),
        kms.hashCode());
    assertNotEquals(EncryptedDataKeyDescription.fromHeader(header(1, AWS_KMS_RSA)).get(0), kms);
    assertNotEquals(
        EncryptedDataKeyDescription.fromHeader(
                header(1, dataKey("aws-kms", "other", new byte[] {1})))
            .get(0),
        kms);
    assertEquals(
        "EncryptedDataKeyDescription(keyProviderId=aws-kms, keyProviderInfo=keyproviderInfo)",
        kms.toString());
    byte[] otherVersion = AWS_KMS_HIERARCHY.ciphertext().clone();
    otherVersion[48 + 28] ^= 1;
    EncryptedDataKeyDescription hierarchy =
        EncryptedDataKeyDescription.fromHeader(header(1, AWS_KMS_HIERARCHY)).get(0);
    EncryptedDataKeyDescription otherHierarchy =
        EncryptedDataKeyDescription.fromHeader(
                header(1, dataKey("aws-kms-hierarchy", "keyproviderInfo", otherVersion)))
            .get(0);
    assertNotEquals(otherHierarchy, hierarchy);
    assertEquals(
        "EncryptedDataKeyDescription(keyProviderId=aws-kms-hierarchy, keyProviderInfo=keyproviderInfo, branchKeyVersion="
            + BRANCH_KEY_VERSION
            + ")",
        hierarchy.toString());
  }

  // Dafny tests "aws-kms" as a prefix: an ID that only contains it, or starts with less, is not an
  // AWS KMS keyring's.
  @Test
  void onlyAnIdStartingWithAwsKmsIsAnAwsKmsKeyring() {
    for (String id : Arrays.asList("my-aws-kms", "aws-km")) {
      EncryptedDataKeyDescription description =
          EncryptedDataKeyDescription.fromHeader(header(1, dataKey(id, "info", new byte[] {1})))
              .get(0);
      assertFalse(description.hasAwsKmsKeyProviderId(), id);
      assertEquals(Optional.empty(), description.keyProviderInfo(), id);
    }
  }
}
