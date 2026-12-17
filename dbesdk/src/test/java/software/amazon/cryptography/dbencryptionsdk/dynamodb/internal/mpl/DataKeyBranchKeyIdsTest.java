// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.Collections;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;
import software.amazon.cryptography.materialproviders.EncryptionContext;

class DataKeyBranchKeyIdsTest {

  private static ParsedHeader headerWithKeyProviderInfo(byte[] keyProviderInfo) {
    return ParsedHeader.builder()
        .signedAttributeActions(Collections.emptyMap())
        .algorithmSuite(DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_SYMSIG_HMAC_SHA384)
        .encryptedDataKeys(
            Collections.singletonList(
                EncryptedDataKey.builder()
                    .keyProviderId("aws-kms-hierarchy")
                    .keyProviderInfo(keyProviderInfo)
                    .ciphertext(new byte[] {1})
                    .build()))
        .storedEncryptionContext(EncryptionContext.empty())
        .encryptionContext(EncryptionContext.empty())
        .selectorContext(Collections.emptyMap())
        .build();
  }

  // 0xFF never appears in UTF-8, so the provider info names no branch key.
  @Test
  void aBranchKeyIdThatIsNotUtf8IsInvalidMaterials() {
    Optional<ParsedHeader> header =
        Optional.of(headerWithKeyProviderInfo(new byte[] {'t', (byte) 0xFF}));

    InvalidMaterialsException thrown =
        assertThrowsExactly(
            InvalidMaterialsException.class, () -> DataKeyBranchKeyIds.ofWrite(header));
    assertEquals("The data key's branch key ID is not valid UTF-8.", thrown.getMessage());
  }
}
