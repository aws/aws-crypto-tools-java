// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.keystore;

import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * HierarchicalKeyringExample and the searchable encryption examples rely on the existence of a
 * DynamoDB-backed keystore with pre-existing branch key material or beacon key material.
 *
 * <p>See CreateKeyStoreTableExample for how to first set up the DynamoDB table that will back this
 * keystore.
 *
 * <p>This example demonstrates configuring a keystore and then using a helper method to create a
 * branch key and beacon key that share the same ID, and returns that ID. This example always
 * creates a new beacon key alongside a new branch key, even if you are not using searchable
 * encryption.
 *
 * <p>This key creation should occur within your control plane.
 */
public class CreateKeyStoreKeyExample {

  public static String createBranchKey(
    String keyStoreTableName,
    String logicalKeyStoreName,
    String kmsKeyArn
  ) {
    // 1. Configure your keystore resource. This SHOULD be the same configuration that was used to
    // create the DynamoDB table in CreateKeyStoreTableExample.
    // The keystore uses a DynamoDB client and an AWS KMS client. Both are optional: without them,
    // the keystore creates its own in the Region of the KMS key ARN. KmsClient.create() and
    // DynamoDbClient.create() use your environment's default Region and credentials instead.
    // The try block closes them when it ends, so everything that uses the keystore stays inside it.
    try (
      DynamoDbClient keyStoreDynamoDbClient = DynamoDbClient.create();
      KmsClient keyStoreKmsClient = KmsClient.create()
    ) {
      DynamoDbKeyStore keyStore = DynamoDbKeyStore
        .builder()
        .ddbTableName(keyStoreTableName)
        .logicalKeyStoreName(logicalKeyStoreName)
        .kmsConfiguration(KmsConfiguration.kmsKeyArn(kmsKeyArn))
        .ddbClient(keyStoreDynamoDbClient)
        .kmsClient(keyStoreKmsClient)
        .build();

      // 2. Create a new branch key and beacon key in the keystore. Both the branch key and the
      // beacon key will share an ID. This creation is eventually consistent.
      return keyStore.createKey().branchKeyId();
    }
  }

  public static void main(String[] args) {
    if (args.length < 3) {
      throw new IllegalArgumentException(
        "To run this example, include the keyStoreTableName, logicalKeyStoreName, and kmsKeyArn in args"
      );
    }
    String keyStoreTableName = args[0];
    String logicalKeyStoreName = args[1];
    String kmsKeyArn = args[2];
    createBranchKey(keyStoreTableName, logicalKeyStoreName, kmsKeyArn);
  }
}
