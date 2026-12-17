// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;

/**
 * Not public API. Reads which branch key wraps an item's data key, for a table with one beacon key
 * per tenant: the hierarchical keyring's key provider info is the branch key ID.
 */
public final class DataKeyBranchKeyIds {

  private static final String HIERARCHICAL_KEYRING_PROVIDER_ID = "aws-kms-hierarchy";

  private DataKeyBranchKeyIds() {}

  /**
   * The branch key ID of an item just encrypted (DynamoDbMiddlewareSupport.dfy {@code
   * GetKeyIdFromHeader}).
   *
   * @throws InvalidConfigurationException if the item has more than one data key, or its data key
   *     is not a hierarchical keyring's
   * @throws InvalidMaterialsException if the branch key ID is not UTF-8
   * @throws InternalException if there is no header; a plaintext write computes no beacons
   */
  public static String ofWrite(Optional<ParsedHeader> header) {
    if (!header.isPresent()) {
      // A plaintext write returns before its beacons are computed.
      throw InternalException.builder()
          .message("In multi-tenant mode, the parsed header is required.")
          .build();
    }
    List<EncryptedDataKey> dataKeys = header.get().encryptedDataKeys();
    if (dataKeys.size() != 1) {
      throw InvalidConfigurationException.builder()
          .message("Encrypt header has more than one Encrypted Data Key")
          .build();
    }
    EncryptedDataKey dataKey = dataKeys.get(0);
    if (!HIERARCHICAL_KEYRING_PROVIDER_ID.equals(dataKey.keyProviderId())) {
      throw InvalidConfigurationException.builder()
          .message(
              "In multi-tenant mode, keyProviderId must be " + HIERARCHICAL_KEYRING_PROVIDER_ID)
          .build();
    }
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(dataKey.keyProviderInfo()))
          .toString();
    } catch (CharacterCodingException e) {
      throw InvalidMaterialsException.builder()
          .message("The data key's branch key ID is not valid UTF-8.")
          .cause(e)
          .build();
    }
  }

  /**
   * The key provider info of a decrypted item's one data key; empty when it has more than one
   * (QueryTransform.dfy and ScanTransform.dfy Output). The provider ID is not checked.
   */
  public static Optional<byte[]> onlyKeyProviderInfo(ParsedHeader header) {
    List<EncryptedDataKey> dataKeys = header.encryptedDataKeys();
    return dataKeys.size() == 1 ? Optional.of(dataKeys.get(0).keyProviderInfo()) : Optional.empty();
  }
}
