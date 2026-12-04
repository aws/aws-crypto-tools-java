package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;

/**
 * The per-table item encrypt/decrypt capability the transforms middleware
 * composes over, mirroring the Dafny {@code itemEncryptor.EncryptItem} /
 * {@code .DecryptItem} call site.
 *
 * <p>The builder supplies one over the table's {@code DynamoDbItemEncryptor}; tests supply their
 * own. A failure is raised as an unchecked exception; the transforms middleware lets it propagate.
 */
interface ItemCryptor {
  /** Encrypt a plaintext DynamoDB item into its encrypted form. */
  Map<String, AttributeValue> encryptItem(
    Map<String, AttributeValue> plaintextItem
  );

  /** Decrypt an encrypted DynamoDB item back to plaintext. */
  Map<String, AttributeValue> decryptItem(
    Map<String, AttributeValue> encryptedItem
  );
}
