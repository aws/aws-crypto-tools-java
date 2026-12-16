// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.PutItemInput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemOutput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.PutItemOutputTransformOutput;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClient;
import aws.cryptography.dbesdk.testserver.server.service.PutItemOutputTransformOperation;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;
import software.amazon.smithy.java.server.RequestContext;

/**
 * Resolves the transforms {@code ClientId}, maps the minimal wire
 * {@code PutItemOutput} / {@code PutItemInput} onto real AWS SDK
 * {@link PutItemResponse} / {@link PutItemRequest}, runs the DBE PutItem
 * decrypt-after transform (restoring the old item's plaintext when
 * {@code ReturnValues} requested it), and maps the transformed response back
 * to the wire shape. A PutItem output with no old-item attributes passes
 * through with no attributes.
 */
public final class PutItemOutputTransformHandler
  implements PutItemOutputTransformOperation {

  private final TransformsClientGuard guard;
  private final OperationWrapper wrapper;
  private final DynamoDbItemCodec itemCodec;

  public PutItemOutputTransformHandler(
    TransformsClientGuard guard,
    OperationWrapper wrapper,
    DynamoDbItemCodec itemCodec
  ) {
    this.guard = guard;
    this.wrapper = wrapper;
    this.itemCodec = itemCodec;
  }

  @Override
  public PutItemOutputTransformOutput putItemOutputTransform(
    PutItemOutputTransformInput input,
    RequestContext context
  ) {
    return wrapper.invoke(
      "PutItemOutputTransform",
      () -> {
        TransformsClient client = guard.resolve(input.getClientId());
        PutItemInput wireInput = input.getOriginalInput();
        PutItemOutput wireOutput = input.getSdkOutput();

        PutItemRequest originalInput = PutItemRequest
          .builder()
          .tableName(wireInput.getTableName())
          .item(itemCodec.toDynamoDb(wireInput.getItem()))
          .build();

        PutItemResponse.Builder sdkOutput = PutItemResponse.builder();
        if (wireOutput.hasAttributes()) {
          sdkOutput.attributes(itemCodec.toDynamoDb(wireOutput.getAttributes()));
        }

        PutItemResponse transformed = client.putItemOutputTransform(
          originalInput,
          sdkOutput.build()
        );

        PutItemOutput.Builder result = PutItemOutput.builder();
        if (
          transformed.hasAttributes() && !transformed.attributes().isEmpty()
        ) {
          result.attributes(itemCodec.toModel(transformed.attributes()));
        }
        return PutItemOutputTransformOutput
          .builder()
          .transformedOutput(result.build())
          .build();
      }
    );
  }
}
