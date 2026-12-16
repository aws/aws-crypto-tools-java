// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.GetNumberOfQueriesInput;
import aws.cryptography.dbesdk.testserver.server.model.GetNumberOfQueriesOutput;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClient;
import aws.cryptography.dbesdk.testserver.server.service.GetNumberOfQueriesOperation;
import software.amazon.smithy.java.server.RequestContext;

/**
 * Resolves the transforms {@code ClientId} and returns how many queries the wire {@code QueryInput}
 * needs to read every partition of its key condition's beacons. The query is mapped as {@code
 * QueryInputTransform} maps it. A library failure reaches the caller as {@code DBESDKClientError}
 * with the library's message.
 */
public final class GetNumberOfQueriesHandler implements GetNumberOfQueriesOperation {

  private final TransformsClientGuard guard;
  private final OperationWrapper wrapper;
  private final DynamoDbItemCodec itemCodec;

  public GetNumberOfQueriesHandler(TransformsClientGuard guard, OperationWrapper wrapper, DynamoDbItemCodec itemCodec) {
    this.guard = guard;
    this.wrapper = wrapper;
    this.itemCodec = itemCodec;
  }

  @Override
  public GetNumberOfQueriesOutput getNumberOfQueries(GetNumberOfQueriesInput input, RequestContext context) {
    return wrapper.invoke(
      "GetNumberOfQueries",
      () -> {
        TransformsClient client = guard.resolve(input.getClientId());
        int numberOfQueries = client.numberOfQueries(QueryRequests.toSdk(input.getSdkInput(), itemCodec));
        return GetNumberOfQueriesOutput.builder().numberOfQueries(numberOfQueries).build();
      }
    );
  }
}
