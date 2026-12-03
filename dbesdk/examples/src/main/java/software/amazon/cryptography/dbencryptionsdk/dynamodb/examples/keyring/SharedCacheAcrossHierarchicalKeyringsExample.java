// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.keyring;

import java.time.Duration;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.cache.DefaultCache;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * This example demonstrates how to use a shared cache across multiple Hierarchical Keyrings. With
 * this functionality, users only need to maintain one common shared cache across multiple
 * Hierarchical Keyrings with different keystore instances, KMS clients, or KMS keys.
 *
 * <p>There are three important parameters that users need to carefully set while providing the shared
 * cache:
 *
 * <p>1. Partition ID - Partition ID is an optional parameter provided to the Hierarchical Keyring input,
 * which distinguishes Cryptographic Material Providers (that is, keyrings) writing to a cache.
 * - If the Partition ID is set and is the same for two Hierarchical Keyrings (or other material
 *   providers), they CAN share the same cache entries in the cache.
 * - If the Partition ID is set and is different for two Hierarchical Keyrings (or other material
 *   providers), they CANNOT share the same cache entries in the cache.
 * - If the Partition ID is not set by the user, it is initialized as a random 16-byte UUID, which
 *   makes it unique for every Hierarchical Keyring, and two Hierarchical Keyrings (or other
 *   material providers) CANNOT share the same cache entries in the cache.
 *
 * <p>2. Logical Keystore Name - This parameter is set by the user when configuring the keystore for
 * the Hierarchical Keyring. This is a logical name for the keystore that holds the branch keys.
 * Suppose you have a physical keystore (K). You create two instances of K (K1 and K2). Now, you
 * create two Hierarchical Keyrings (HK1 and HK2) with these keystore instances (K1 and K2
 * respectively).
 * - If you want to share cache entries across these two keyrings, you should set the logical
 *   keystore names for both the keystore instances (K1 and K2) to be the same.
 * - If you set the logical keystore names for K1 and K2 to be different, HK1 (which uses keystore
 *   instance K1) and HK2 (which uses keystore instance K2) will NOT be able to share cache
 *   entries.
 *
 * <p>3. Branch Key ID - Choose an effective scheme for assigning branch key IDs.
 *
 * <p>The example below demonstrates these parameters. Notice that both K1 and K2 are instances of
 * the same physical keystore (K). You MUST NEVER have two different physical keystores with the
 * same logical keystore name.
 *
 * <p>Important Note: If you have two or more Hierarchical Keyrings with:
 * - Same Partition ID
 * - Same Logical Keystore Name of the keystore for the Hierarchical Keyring
 * - Same Branch Key ID
 * then they WILL share the cache entries in the shared cache.
 * Please make sure that you set all of Partition ID, Logical Keystore Name and Branch Key ID
 * to be the same for two Hierarchical Keyrings if and only if you want them to share cache entries.
 *
 * <p>This example sets up DynamoDB Encryption for the AWS SDK client using the Hierarchical Keyring,
 * which establishes a key hierarchy where "branch" keys are persisted in DynamoDB. These branch keys
 * are used to protect your data keys, and these branch keys are themselves protected by a root KMS
 * key.
 *
 * <p>This example first creates a shared cache that you can use across multiple Hierarchical Keyrings.
 * The example then configures two Hierarchical Keyrings (HK1 and HK2) with the shared cache, a
 * branch key ID, and two instances (K1 and K2) of the same physical keystore (K): HK1 uses K1 and
 * HK2 uses K2. The example sets the same Partition ID for HK1 and HK2, so the two keyrings can
 * share cache entries. If you set different Partition IDs for the Hierarchical Keyrings, or
 * different logical keystore names for the keystore instances, then the keyrings will NOT be able
 * to share cache entries.
 *
 * <p>Running this example requires access to the DynamoDB table whose name is provided in CLI
 * arguments. This table must be configured with the following partition key and sort key:
 *   - Partition key is named "partition_key" with type (S)
 *   - Sort key is named "sort_key" with type (N)
 *
 * <p>This example also requires using a KMS key whose ARN is provided in CLI arguments. You need
 * the following access on this key:
 *   - Decrypt
 */
public class SharedCacheAcrossHierarchicalKeyringsExample {

  public static void putAndGetItem(
    String tableName,
    String branchKeyId,
    String keyStoreTableName,
    String logicalKeyStoreName,
    String partitionId,
    String kmsKeyArn
  ) {
    // 1. Create the cache to share across multiple Hierarchical Keyrings. Passing the same cache
    //    object to each keyring is what makes them share it; each keyring still sets its own TTL
    //    (time to live).
    DefaultCache sharedCache = DefaultCache.builder().entryCapacity(100).build();

    // Initial keystore setup: This example requires that you have already
    // created your keystore, and have populated it with a new branch key.

    // 2. Configure your keystore resource keystore1.
    //    This SHOULD be the same configuration that you used
    //    to initially create and populate your keystore.
    // keyStoreTableName is the physical keystore,
    // and keystore1 is an instance of this physical keystore.
    // The DynamoDB and AWS KMS clients the keystore uses. Both are optional: without them, the
    // keystore creates its own in the Region of the KMS key ARN. KmsClient.create() and
    // DynamoDbClient.create() use your environment's default Region and credentials instead.
    // The try block closes them when it ends, so everything that uses the keystore stays inside it.
    try (
      DynamoDbClient keyStore1DynamoDbClient = DynamoDbClient.create();
      KmsClient keyStore1KmsClient = KmsClient.create()
    ) {
      DynamoDbKeyStore keystore1 = DynamoDbKeyStore
        .builder()
        .ddbTableName(keyStoreTableName)
        .logicalKeyStoreName(logicalKeyStoreName)
        .kmsConfiguration(KmsConfiguration.kmsKeyArn(kmsKeyArn))
        .ddbClient(keyStore1DynamoDbClient)
        .kmsClient(keyStore1KmsClient)
        .build();

      // 3. Create the Hierarchical Keyring HK1 with keystore instance K1, partitionId,
      //    the shared cache and the branch key ID.
      //    Unlike HierarchicalKeyringExample, where only one keyring uses its cache, this passes the
      //    same cache object to both keyrings, so they share it.

      // This example creates a Hierarchical Keyring for a single branch key ID. You can, however,
      // use an ItemBranchKeyIdSupplier if your use case needs one. See HierarchicalKeyringExample
      // for more information.

      // Please make sure that you read the guidance on how to set Partition ID, Logical Keystore
      // Name and Branch Key ID at the top of this example before creating Hierarchical Keyrings
      // with a shared cache.
      // This example takes partitionId from its arguments.
      Keyring hierarchicalKeyring1 = AwsKmsHierarchicalKeyring
        .builder()
        .keyStore(keystore1)
        .branchKeyId(branchKeyId)
        // How often the keyring calls AWS KMS again to authorize use of the branch keys
        .ttl(Duration.ofSeconds(600))
        .cache(sharedCache)
        .partitionId(partitionId)
        .build();

      // 4. Decide how each attribute of your items is protected. BasicPutGetExample
      //    explains each action (encryptAndSign, signOnly, signAndIncludeInEncryptionContext,
      //    doNothing), and why the partition and sort keys get none.
      //    Every attribute you write must either have an action or start with the prefix set below;
      //    writing an item with any other attribute fails.
      //
      //    Then decide which attributes are left out of the signature. Two separate settings do this.
      //    They do different jobs, and you can use either one, both, or neither:
      //
      //    - doNothingPrefix(":") is a naming rule. Every attribute whose name starts with this text
      //      is treated as doNothing, without being listed anywhere. The prefix is compared as plain
      //      text: it is not a pattern, and characters such as "*" have no special meaning. It lets
      //      you add new unsigned attributes later just by naming them with the prefix, with no
      //      configuration change. Pick the prefix before you write any items, and do not change it
      //      afterwards.
      //
      //    - doNothing("name", ...) lists specific attributes by name, for unsigned attributes whose
      //      names do not start with the prefix. Never remove a name from this list while items that
      //      have that attribute may still be in the table, or reading those items fails. To add a
      //      name, first update the configuration on every reader, and only then start writing the
      //      new attribute.
      //
      //    This example sets the prefix ":" so that unsigned attributes can be added later. The items
      //    it writes do not have any yet.

      // Build the schema from the choices above.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("partition_key")
        .sortKeyName("sort_key")
        .encryptAndSign("sensitive_data")
        .doNothingPrefix(":")
        .build();

      // 5. Get the DynamoDB client for Hierarchical Keyring 1.
      try (
        DynamoDbClient dynamoDbClient1 = createDynamoDbClient(
          tableName,
          hierarchicalKeyring1,
          schema
        )
      ) {
        // 6. Encrypt and decrypt round trip with dynamoDbClient1
        putAndGetItemWithClient(tableName, dynamoDbClient1);

        // Through the above encrypt and decrypt round trip, the cache will be populated and
        // the cache entries can be used by another Hierarchical Keyring with the
        // - Same Partition ID
        // - Same Logical Keystore Name of the keystore for the Hierarchical Keyring
        // - Same Branch Key ID

        // 7. Configure your keystore resource keystore2.
        //       This SHOULD be the same configuration that you used
        //       to initially create and populate your physical keystore.
        //    keyStoreTableName is the physical keystore,
        //    and keystore2 is an instance of this physical keystore.

        // Unlike keystore1, keystore2 is a discovery keystore: KmsConfiguration.discovery() uses
        // the KMS key ARN stored with each branch key instead of one configured KMS key ARN. A
        // discovery keystore can read branch keys, which is all a keyring needs, but it cannot
        // create or version them. This shows that the two keystores do not need the same KMS
        // configuration to share cache entries. You need permission to use the KMS key that
        // protects the branch key.

        // - If you want to share cache entries across two keyrings HK1 and HK2,
        //   you should set the logical keystore names for both
        //   keystore instances (K1 and K2) to be the same.
        // - If you set the logical keystore names for K1 and K2 to be different,
        //   HK1 (which uses keystore instance K1) and HK2 (which uses keystore
        //   instance K2) will NOT be able to share cache entries.
        // The DynamoDB and AWS KMS clients the keystore uses. Both are optional: without them, the
        // keystore creates its own in the Region of the KMS key ARN. KmsClient.create() and
        // DynamoDbClient.create() use your environment's default Region and credentials instead.
        // The try block closes them when it ends, so everything that uses the keystore stays inside it.
        try (
          DynamoDbClient keyStore2DynamoDbClient = DynamoDbClient.create();
          KmsClient keyStore2KmsClient = KmsClient.create()
        ) {
          DynamoDbKeyStore keystore2 = DynamoDbKeyStore
            .builder()
            .ddbTableName(keyStoreTableName)
            .logicalKeyStoreName(logicalKeyStoreName)
            .kmsConfiguration(KmsConfiguration.discovery())
            .ddbClient(keyStore2DynamoDbClient)
            .kmsClient(keyStore2KmsClient)
            .build();

          // 8. Create the Hierarchical Keyring HK2 with keystore instance K2, the shared cache
          //    and the same partitionId and branch key ID used in HK1 so that the keyrings share
          //    cache entries (and get cache hits).

          // Please make sure that you read the guidance on how to set Partition ID, Logical
          // Keystore Name and Branch Key ID at the top of this example before creating Hierarchical
          // Keyrings with a shared cache. This example takes partitionId from its arguments.
          Keyring hierarchicalKeyring2 = AwsKmsHierarchicalKeyring
            .builder()
            .keyStore(keystore2)
            .branchKeyId(branchKeyId)
            // How often the keyring calls AWS KMS again to authorize use of the branch keys
            .ttl(Duration.ofSeconds(600))
            .cache(sharedCache)
            .partitionId(partitionId)
            .build();

          // 9. Get the DynamoDB client for Hierarchical Keyring 2.
          try (
            DynamoDbClient dynamoDbClient2 = createDynamoDbClient(
              tableName,
              hierarchicalKeyring2,
              schema
            )
          ) {
            // 10. Encrypt and decrypt round trip with dynamoDbClient2
            putAndGetItemWithClient(tableName, dynamoDbClient2);
          }
        }
      }
    }
  }

  private static DynamoDbClient createDynamoDbClient(
    String tableName,
    Keyring hierarchicalKeyring,
    ItemEncryptionSchema schema
  ) {
    // Create the DynamoDB Encryption configuration for the table that this example writes to.
    DynamoDbTableEncryptionConfig config = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(tableName)
      .schema(schema)
      .keyring(hierarchicalKeyring)
      .build();

    // Create the DynamoDB Encryption Interceptor
    DynamoDbEncryptionInterceptor encryptionInterceptor =
      DynamoDbEncryptionInterceptor.builder().tableConfigs(config).build();

    // Create a new AWS SDK DynamoDB client using the DynamoDB Encryption Interceptor above
    DynamoDbClient dynamoDbClient = DynamoDbClient
      .builder()
      .overrideConfiguration(overrides ->
        overrides.addExecutionInterceptor(encryptionInterceptor)
      )
      .build();

    return dynamoDbClient;
  }

  private static void putAndGetItemWithClient(
    String tableName,
    DynamoDbClient dynamoDbClient
  ) {
    // Put an item into the table using the given DynamoDB client.
    // Before the item gets sent to DynamoDB, it will be encrypted
    // client-side, according to the configuration.
    Map<String, AttributeValue> item = Map.of(
      "partition_key",
      AttributeValue.fromS("id"),
      "sort_key",
      AttributeValue.fromN("0"),
      "sensitive_data",
      AttributeValue.fromS("encrypt and sign me!")
    );
    PutItemRequest putRequest = PutItemRequest
      .builder()
      .tableName(tableName)
      .item(item)
      .build();

    dynamoDbClient.putItem(putRequest);

    // Get the item back from the table using the same client.
    // The client will decrypt the item client-side, and return
    // the original item.
    Map<String, AttributeValue> keyToGet = Map.of(
      "partition_key",
      AttributeValue.fromS("id"),
      "sort_key",
      AttributeValue.fromN("0")
    );
    GetItemRequest getRequest = GetItemRequest
      .builder()
      .key(keyToGet)
      .tableName(tableName)
      .build();

    GetItemResponse getResponse = dynamoDbClient.getItem(getRequest);

    // Demonstrate that GetItem succeeded and returned the decrypted item
    Map<String, AttributeValue> returnedItem = getResponse.item();
    assert returnedItem
      .get("sensitive_data")
      .s()
      .equals("encrypt and sign me!");
  }

  public static void main(String[] args) {
    if (args.length < 6) {
      throw new IllegalArgumentException(
        "To run this example, include the table name, branchKeyId, " +
        "keyStoreTableName, logicalKeyStoreName, partitionId, and kmsKeyArn in args"
      );
    }
    String tableName = args[0];
    String branchKeyId = args[1];
    String keyStoreTableName = args[2];
    String logicalKeyStoreName = args[3];
    String partitionId = args[4];
    String kmsKeyArn = args[5];
    putAndGetItem(
      tableName,
      branchKeyId,
      keyStoreTableName,
      logicalKeyStoreName,
      partitionId,
      kmsKeyArn
    );
  }
}
