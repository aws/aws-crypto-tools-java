// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BranchKeyIdRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemBranchKeyIdSupplier;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.SelectorContext;
import software.amazon.cryptography.materialproviders.keyrings.GetBranchKeyIdRequest;
import software.amazon.cryptography.materialproviders.keyrings.GetBranchKeyIdResponse;

/** The MPL side of {@link ItemBranchKeyIdSupplier} (Dafny {@code DynamoDbEncryptionBranchKeyIdSupplier}). */
public final class ItemBranchKeyIds {

  private ItemBranchKeyIds() {}

  public static GetBranchKeyIdResponse getBranchKeyId(
    ItemBranchKeyIdSupplier supplier,
    GetBranchKeyIdRequest request
  ) {
    Map<String, String> context = request.encryptionContext();
    Map<String, byte[]> utf8 = new HashMap<>(context.size() * 2);
    for (Map.Entry<String, String> entry : context.entrySet()) {
      utf8.put(entry.getKey(), entry.getValue().getBytes(StandardCharsets.UTF_8));
    }
    BranchKeyIdRequest itemRequest = BranchKeyIdRequest.builder().attributes(SelectorContext.of(utf8)).build();
    // The DB-ESDK has no resource type for a branch key ID supplier, so its failures name none.
    String branchKeyId = CallerComponents.call(() -> supplier.getBranchKeyId(itemRequest), null);
    return GetBranchKeyIdResponse.builder().branchKeyId(branchKeyId).build();
  }
}
