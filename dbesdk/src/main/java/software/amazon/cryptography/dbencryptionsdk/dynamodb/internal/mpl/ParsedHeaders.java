// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;
import software.amazon.cryptography.structuredencryption.CryptoAction;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;
import software.amazon.cryptography.materialproviders.EncryptionContext;

/** Builds the public {@link ParsedHeader} from StructuredEncryption's, in MPL types. */
public final class ParsedHeaders {

  private static final byte DBE_ALGORITHM_FAMILY = 0x67;

  private ParsedHeaders() {}

  public static ParsedHeader of(
    software.amazon.cryptography.structuredencryption.internal.ParsedHeader header,
    Map<String, CryptoAction> signedAttributeActions,
    Map<String, AttributeValue> selectorContext
  ) {
    List<EncryptedDataKey> encryptedDataKeys = new ArrayList<>(header.encryptedDataKeys().size());
    for (
      software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey encryptedDataKey :
      header.encryptedDataKeys()
    ) {
      encryptedDataKeys.add(
        EncryptedDataKey
          .builder()
          .keyProviderIdUtf8(encryptedDataKey.keyProviderId())
          .keyProviderInfo(encryptedDataKey.keyProviderInfo())
          .ciphertext(encryptedDataKey.ciphertext())
          .build()
      );
    }
    return ParsedHeader
      .builder()
      .signedAttributeActions(signedAttributeActions)
      .algorithmSuite(
        DbeAlgorithmSuite.fromBinaryId(
          new byte[] { DBE_ALGORITHM_FAMILY, header.algorithmSuite().flavor() }
        )
      )
      .encryptedDataKeys(encryptedDataKeys)
      .storedEncryptionContext(EncryptionContext.fromUtf8(header.storedEncryptionContext()))
      .encryptionContext(EncryptionContext.fromUtf8(header.encryptionContext()))
      .selectorContext(selectorContext)
      .build();
  }
}
