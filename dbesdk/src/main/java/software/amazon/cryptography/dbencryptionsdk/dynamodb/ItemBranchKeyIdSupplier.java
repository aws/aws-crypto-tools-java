// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.ItemBranchKeyIds;
import software.amazon.cryptography.materialproviders.keyrings.BranchKeyIdSupplier;
import software.amazon.cryptography.materialproviders.keyrings.GetBranchKeyIdRequest;
import software.amazon.cryptography.materialproviders.keyrings.GetBranchKeyIdResponse;

/**
 * Chooses the branch key for an item from its primary key and its signAndIncludeInEncryptionContext
 * attributes. Pass it to a hierarchical keyring's {@code branchKeyIdSupplier}; implement only
 * {@link #getBranchKeyId(BranchKeyIdRequest)}.
 *
 * <p>The keyring calls it for every item it encrypts or decrypts, possibly from several threads at
 * once, so an implementation must be thread-safe. It is called on the thread that calls the
 * library; through the interceptor, which accepts only the synchronous client, that is the thread
 * that makes the DynamoDB call.
 */
// A lambda for this interface implements getBranchKeyId(BranchKeyIdRequest); the default method
// that adapts it to the MPL's BranchKeyIdSupplier is the point of the interface, so the change of
// functional method that Error Prone warns about is the design.
@SuppressWarnings("FunctionalInterfaceMethodChanged")
@FunctionalInterface
public interface ItemBranchKeyIdSupplier extends BranchKeyIdSupplier {
  /** The branch key ID to use for the item that {@code request} describes. */
  String getBranchKeyId(BranchKeyIdRequest request);

  /**
   * Turns the encryption context the keyring receives back into the item's attributes and calls
   * {@link #getBranchKeyId(BranchKeyIdRequest)}. Don't override it: the keyring calls this method.
   *
   * @throws software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException
   *     if the encryption context does not hold the item's key or does not decode
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException
   *     if {@link #getBranchKeyId(BranchKeyIdRequest)} throws: a DB-ESDK exception unchanged, the
   *     same kind for an MPL exception, the AWS kind for an AWS SDK exception, and otherwise a
   *     {@link
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException}
   *     whose cause is that exception; none of these names a resource
   */
  @Override
  default GetBranchKeyIdResponse getBranchKeyId(GetBranchKeyIdRequest request) {
    return ItemBranchKeyIds.getBranchKeyId(this, request);
  }
}
