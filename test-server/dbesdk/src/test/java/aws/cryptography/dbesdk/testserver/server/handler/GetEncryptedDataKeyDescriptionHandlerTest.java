// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.AttributeValue;
import aws.cryptography.dbesdk.testserver.server.model.DBESDKClientError;
import aws.cryptography.dbesdk.testserver.server.model.EncryptedDataKeyDescription;
import aws.cryptography.dbesdk.testserver.server.model.EncryptedDataKeyDescriptionSource;
import aws.cryptography.dbesdk.testserver.server.model.GenericServerError;
import aws.cryptography.dbesdk.testserver.server.model.GetEncryptedDataKeyDescriptionInput;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.EncryptedDataKey;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.Header;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.wire.PartialHeader;

// Known values from DB-ESDK test/DynamoDbGetEncryptedDataKeyDescriptionTest.dfy (main 2c5c6d2e):
// testAwsKmsHDataKey decodes to branch key version 155b7a3d-7625-4826-4302-113d1179075a.
class GetEncryptedDataKeyDescriptionHandlerTest {

  private static final String BRANCH_KEY_VERSION = "155b7a3d-7625-4826-4302-113d1179075a";
  private static final byte[] HIERARCHY_CIPHERTEXT = bytes(
    64, 92, 115, 7, 85, 121, 112, 79, 69, 12, 82, 25, 67, 34, 11, 66, 93, 45, 40, 23, 90, 61, 16, 28, 59, 114, 52, 122,
    50, 23, 11, 101, 48, 53, 30, 120, 51, 74, 77, 53, 57, 99, 53, 13, 30, 21, 109, 85, 15, 86, 47, 84, 91, 85, 87, 60, 4,
    56, 67, 74, 29, 87, 85, 106, 8, 82, 63, 114, 100, 110, 68, 58, 83, 24, 111, 41, 21, 91, 122, 61, 118, 37, 72, 38, 67,
    2, 17, 61, 17, 121, 7, 90, 117, 49, 30, 20, 89, 68, 33, 111, 107, 5, 120, 20, 95, 78, 70, 2, 49, 84, 39, 50, 40, 40,
    115, 114, 76, 18, 103, 84, 34, 123, 1, 125, 61, 33, 13, 18, 81, 24, 53, 53, 26, 60, 52, 85, 81, 96, 85, 72
  );

  private final GetEncryptedDataKeyDescriptionHandler handler = new GetEncryptedDataKeyDescriptionHandler(
    new OperationWrapper(),
    new DynamoDbItemCodec()
  );

  @Test
  void aHeaderDescribesEachKeyInOrderAndLeavesEmptyFieldsAbsent() {
    byte[] header = header(
      new EncryptedDataKey(utf8("aws-kms-hierarchy"), utf8("branch-key"), HIERARCHY_CIPHERTEXT),
      new EncryptedDataKey(utf8("raw-rsa"), new byte[] { 1, 2 }, new byte[] { 3 })
    );

    List<EncryptedDataKeyDescription> descriptions = describe(
      EncryptedDataKeyDescriptionSource.builder().header(ByteBuffer.wrap(header)).build()
    );

    assertEquals(2, descriptions.size());
    EncryptedDataKeyDescription hierarchy = descriptions.get(0);
    assertEquals("aws-kms-hierarchy", hierarchy.getKeyProviderId());
    assertEquals("branch-key", hierarchy.getKeyProviderInfo());
    assertEquals("branch-key", hierarchy.getBranchKeyId());
    assertEquals(BRANCH_KEY_VERSION, hierarchy.getBranchKeyVersion());
    EncryptedDataKeyDescription rawRsa = descriptions.get(1);
    assertEquals("raw-rsa", rawRsa.getKeyProviderId());
    assertNull(rawRsa.getKeyProviderInfo());
    assertNull(rawRsa.getBranchKeyId());
    assertNull(rawRsa.getBranchKeyVersion());
  }

  @Test
  void anItemIsDescribedFromItsHeaderAttribute() {
    byte[] header = header(new EncryptedDataKey(utf8("aws-kms"), utf8("key-arn"), new byte[] { 1 }));
    Map<String, AttributeValue> item = Map.of(
      "pk",
      AttributeValue.builder().s("id").build(),
      "aws_dbe_head",
      AttributeValue.builder().b(ByteBuffer.wrap(header)).build()
    );

    List<EncryptedDataKeyDescription> descriptions = describe(
      EncryptedDataKeyDescriptionSource.builder().item(item).build()
    );

    assertEquals(1, descriptions.size());
    assertEquals("aws-kms", descriptions.get(0).getKeyProviderId());
    assertEquals("key-arn", descriptions.get(0).getKeyProviderInfo());
    // Dafny sets the branch key ID for every "aws-kms" key provider ID, not only the hierarchy's.
    assertEquals("key-arn", descriptions.get(0).getBranchKeyId());
    assertNull(descriptions.get(0).getBranchKeyVersion());
  }

  // The commons test itemWithoutHeaderRejected matches on the library's message.
  @Test
  void anItemWithoutAHeaderIsAClientErrorWithTheLibrarysMessage() {
    EncryptedDataKeyDescriptionSource source = EncryptedDataKeyDescriptionSource
      .builder()
      .item(Map.of("pk", AttributeValue.builder().s("id").build()))
      .build();

    DBESDKClientError error = assertThrowsExactly(DBESDKClientError.class, () -> describe(source));
    assertEquals("Header not found in the DynamoDB item.", error.getMessage());
  }

  @Test
  void aHeaderThatDoesNotParseIsAClientError() {
    byte[] truncated = Arrays.copyOf(header(new EncryptedDataKey(utf8("aws-kms"), utf8("key-arn"), new byte[] { 1 })), 10);
    EncryptedDataKeyDescriptionSource source = EncryptedDataKeyDescriptionSource
      .builder()
      .header(ByteBuffer.wrap(truncated))
      .build();

    assertThrowsExactly(DBESDKClientError.class, () -> describe(source));
  }

  @Test
  void anUnknownInputMemberIsAServerError() {
    EncryptedDataKeyDescriptionSource source = new EncryptedDataKeyDescriptionSource.$Unknown("other");

    assertThrowsExactly(GenericServerError.class, () -> describe(source));
  }

  private List<EncryptedDataKeyDescription> describe(EncryptedDataKeyDescriptionSource source) {
    return handler
      .getEncryptedDataKeyDescription(GetEncryptedDataKeyDescriptionInput.builder().input(source).build(), null)
      .getDescriptions();
  }

  private static byte[] header(EncryptedDataKey... dataKeys) {
    byte[] messageId = new byte[32];
    byte[] partial = Header.serialize(
      new PartialHeader(1, (byte) 1, messageId, new byte[] { 0x65 }, Map.of("abc", utf8("def")), List.of(dataKeys))
    );
    // Any 32 trailing bytes stand in for the commitment, which the operation does not check.
    byte[] full = new byte[partial.length + 32];
    System.arraycopy(partial, 0, full, 0, partial.length);
    return full;
  }

  private static byte[] utf8(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] bytes(int... values) {
    byte[] out = new byte[values.length];
    for (int i = 0; i < values.length; i++) {
      out[i] = (byte) values[i];
    }
    return out;
  }
}
