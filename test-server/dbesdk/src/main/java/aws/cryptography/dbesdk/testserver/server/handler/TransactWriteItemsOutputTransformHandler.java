// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItem;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsOutput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItemsOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClient;
import aws.cryptography.dbesdk.testserver.server.service.TransactWriteItemsOutputTransformOperation;
import java.util.ArrayList;
import java.util.List;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsResponse;
import software.amazon.smithy.java.server.RequestContext;

/**
 * Resolves the transforms {@code ClientId}, rebuilds the real AWS SDK
 * {@link TransactWriteItemsRequest} from the wire {@code TransactWriteItemsInput}
 * (with the input transform's mapping), and runs the DBE
 * decrypt-after transform against an empty {@link TransactWriteItemsResponse}
 * (the operation returns no data on success; {@code TransactWriteItemsOutput}
 * carries no members).
 */
public final class TransactWriteItemsOutputTransformHandler
  implements TransactWriteItemsOutputTransformOperation {

  private final TransformsClientGuard guard;
  private final OperationWrapper wrapper;
  private final TransactWriteItemCodec transactItemCodec;

  public TransactWriteItemsOutputTransformHandler(
    TransformsClientGuard guard,
    OperationWrapper wrapper,
    DynamoDbItemCodec itemCodec
  ) {
    this.guard = guard;
    this.wrapper = wrapper;
    this.transactItemCodec = new TransactWriteItemCodec(itemCodec);
  }

  @Override
  public TransactWriteItemsOutputTransformOutput transactWriteItemsOutputTransform(
    TransactWriteItemsOutputTransformInput input,
    RequestContext context
  ) {
    return wrapper.invoke(
      "TransactWriteItemsOutputTransform",
      () -> {
        TransformsClient client = guard.resolve(input.getClientId());
        TransactWriteItemsInput wireInput = input.getOriginalInput();

        List<
          software.amazon.awssdk.services.dynamodb.model.TransactWriteItem
        > sdkItems = new ArrayList<>(wireInput.getTransactItems().size());
        for (TransactWriteItem item : wireInput.getTransactItems()) {
          sdkItems.add(transactItemCodec.toSdk(item));
        }
        TransactWriteItemsRequest originalInput = TransactWriteItemsRequest
          .builder()
          .transactItems(sdkItems)
          .build();

        client.transactWriteItemsOutputTransform(
          originalInput,
          TransactWriteItemsResponse.builder().build()
        );

        return TransactWriteItemsOutputTransformOutput
          .builder()
          .transformedOutput(TransactWriteItemsOutput.builder().build())
          .build();
      }
    );
  }
}
