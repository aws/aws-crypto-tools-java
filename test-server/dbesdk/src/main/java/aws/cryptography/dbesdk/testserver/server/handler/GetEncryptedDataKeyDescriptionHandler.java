package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.EncryptedDataKeyDescription;
import aws.cryptography.dbesdk.testserver.server.model.EncryptedDataKeyDescriptionSource;
import aws.cryptography.dbesdk.testserver.server.model.GetEncryptedDataKeyDescriptionInput;
import aws.cryptography.dbesdk.testserver.server.model.GetEncryptedDataKeyDescriptionOutput;
import aws.cryptography.dbesdk.testserver.server.service.GetEncryptedDataKeyDescriptionOperation;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.smithy.java.server.RequestContext;

/**
 * Describes the encrypted data keys of a header, given as bytes or as an encrypted item's
 * {@code aws_dbe_head} attribute. The operation only parses the header, so it needs no client ID
 * or keyring. A DB-ESDK failure, such as an item with no header, reaches the caller as a
 * {@code DBESDKClientError} carrying the library's message.
 */
public final class GetEncryptedDataKeyDescriptionHandler
  implements GetEncryptedDataKeyDescriptionOperation {

  private final OperationWrapper wrapper;
  private final DdbItemCodec itemCodec;

  public GetEncryptedDataKeyDescriptionHandler(
    OperationWrapper wrapper,
    DdbItemCodec itemCodec
  ) {
    this.wrapper = wrapper;
    this.itemCodec = itemCodec;
  }

  @Override
  public GetEncryptedDataKeyDescriptionOutput getEncryptedDataKeyDescription(
    GetEncryptedDataKeyDescriptionInput input,
    RequestContext context
  ) {
    return wrapper.invoke(
      "GetEncryptedDataKeyDescription",
      () -> {
        List<software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription> described =
          describe(input.getInput());
        List<EncryptedDataKeyDescription> descriptions = new ArrayList<>(
          described.size()
        );
        for (software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription description : described) {
          descriptions.add(
            EncryptedDataKeyDescription
              .builder()
              .keyProviderId(description.keyProviderId())
              .keyProviderInfo(description.keyProviderInfo().orElse(null))
              .branchKeyId(description.branchKeyId().orElse(null))
              .branchKeyVersion(description.branchKeyVersion().orElse(null))
              .build()
          );
        }
        return GetEncryptedDataKeyDescriptionOutput
          .builder()
          .descriptions(descriptions)
          .build();
      }
    );
  }

  private List<software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription> describe(
    EncryptedDataKeyDescriptionSource source
  ) throws DbesdkClientException {
    try {
      if (source instanceof EncryptedDataKeyDescriptionSource.HeaderMember header) {
        return software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription.fromHeader(
          bytes(header.header())
        );
      }
      if (source instanceof EncryptedDataKeyDescriptionSource.ItemMember item) {
        return software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription.fromItem(
          itemCodec.toDdb(item.item())
        );
      }
    } catch (DynamoDbEncryptionException failure) {
      throw new DbesdkClientException(failure);
    }
    throw new IllegalArgumentException(
      "GetEncryptedDataKeyDescription input has neither a header nor an item."
    );
  }

  private static byte[] bytes(ByteBuffer buffer) {
    byte[] out = new byte[buffer.remaining()];
    buffer.duplicate().get(out);
    return out;
  }
}
