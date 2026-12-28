// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.searchableencryption;

import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.PartitionSelector;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.ExampleUtils;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * This example demonstrates a partition selector: your own rule for which partition each item
 * goes to, instead of the default random choice.
 *
 * <p>PartitionedBeaconSearchableEncryptionExample explains beacon partitions. By default the
 * library puts each item in a random partition, which splits a common value most evenly. When you
 * know your data, a selector lets you treat values differently. Here, the last names that are
 * common in this table go to a random partition, so their beacons do not stand out, and every
 * other last name goes to partition 0. A rare name is not at risk of standing out, so it gains
 * nothing from partitions, and keeping it in one partition means a search for it needs only one
 * request instead of one per partition.
 *
 * <p>A deterministic rule like this splits common values less evenly than a random choice does,
 * so use it only where you know which values are common.
 *
 * <p>The library calls the selector once for each item that it writes, with the item's plaintext
 * attributes, the number of partitions, and the logical table name. It must return a partition
 * number from 0 to numberOfPartitions - 1.
 *
 * <p>Running this example requires access to a DynamoDB table with the following partition key
 * and sort key:
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "user_id" with type (S)
 * This table must have a Global Secondary Index (GSI) named "LastName-index":
 *   - Partition key is named "aws_dbe_b_last_name" with type (S)
 *   - Sort key is named "tenant_id" with type (S)
 *   - Projection type ALL. The client decrypts every item a query returns, which needs all of the
 *     item's signed attributes and its aws_dbe_head and aws_dbe_foot attributes.
 *
 * <p>The example requires the following ordered input command line parameters:
 *   1. Name of the DynamoDB table that this example writes items to and queries
 *   2. Branch key ID for a branch key that was previously created in your keystore. See the
 *      CreateKeyStoreKeyExample.
 *   3. Branch key wrapping KMS key ARN for the KMS key used to create the branch key with ID
 *      given in parameter 2
 *   4. Name of the DynamoDB table that holds the keystore
 */
public class PartitionSelectorSearchableEncryptionExample {

  private static final String GSI_NAME = "LastName-index";
  // The last names that this application knows are common in its data.
  private static final Set<String> COMMON_LAST_NAMES = Set.of(
    "Smith",
    "Johnson"
  );

  public static void putAndQueryItems(
    String tableName,
    String branchKeyId,
    String branchKeyWrappingKmsKeyArn,
    String keyStoreTableName
  ) {
    // 1. Create a standard beacon on the last name. It does not set numberOfPartitions, so it uses
    //    all 4 partitions of the beacon configuration in step 4.
    StandardBeacon lastNameBeacon = StandardBeacon
      .builder()
      .name("last_name")
      .bitLength(10)
      .build();

    // 2. Define the partition selector: a random partition for a common last name, and
    //    partition 0 for any other. An item may have no last name, or one that is not a string;
    //    this selector treats it like a rare name. Which partition such an item gets is your
    //    application's choice.
    PartitionSelector commonNamesSpreadSelector = (
      item,
      numberOfPartitions,
      logicalTableName
    ) -> {
      AttributeValue lastName = item.get("last_name");
      if (
        lastName != null &&
        lastName.s() != null &&
        COMMON_LAST_NAMES.contains(lastName.s())
      ) {
        return ThreadLocalRandom.current().nextInt(numberOfPartitions);
      }
      return 0;
    };

    // 3. Configure the keystore
    //    These are the same constructions as in BasicSearchableEncryptionExample, which describes
    //    them in more detail.
    try (
      DynamoDbClient keyStoreDynamoDbClient = DynamoDbClient.create();
      KmsClient keyStoreKmsClient = KmsClient.create()
    ) {
      DynamoDbKeyStore keyStore = DynamoDbKeyStore
        .builder()
        .ddbTableName(keyStoreTableName)
        .logicalKeyStoreName(keyStoreTableName)
        .kmsConfiguration(
          KmsConfiguration.kmsKeyArn(branchKeyWrappingKmsKeyArn)
        )
        .ddbClient(keyStoreDynamoDbClient)
        .kmsClient(keyStoreKmsClient)
        .build();

      // 4. Create the beacon configuration with 4 partitions and the selector from step 2.
      BeaconKeySource beaconKeySource = BeaconKeySource
        .singleBeaconKey(branchKeyId)
        .cacheTtl(Duration.ofSeconds(6000))
        .build();
      BeaconConfig beaconConfig = BeaconConfig
        .builder()
        .standardBeacons(lastNameBeacon)
        .maximumNumberOfPartitions(4)
        .partitionSelector(commonNamesSpreadSelector)
        .keyStore(keyStore)
        .keySource(beaconKeySource)
        .build();

      // 5. Create a Hierarchical Keyring
      //    This is the same configuration as in BasicSearchableEncryptionExample.
      Keyring kmsKeyring = AwsKmsHierarchicalKeyring
        .builder()
        .branchKeyId(branchKeyId)
        .keyStore(keyStore)
        .ttl(Duration.ofSeconds(6000))
        .build();

      // 6. Decide how each attribute of your items is protected. BasicPutGetExample explains each
      //    action, and why the partition and sort keys get none. The last name is encrypted,
      //    because a beacon may only be defined on an encrypted attribute.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("tenant_id")
        .sortKeyName("user_id")
        .encryptAndSign("last_name")
        .build();

      // 7. Create the DynamoDB Encryption configuration, the interceptor, and a DynamoDB client
      //    that uses it.
      DynamoDbTableEncryptionConfig config = DynamoDbTableEncryptionConfig
        .builder()
        .tableName(tableName)
        .schema(schema)
        .keyring(kmsKeyring)
        .beaconConfig(beaconConfig)
        .build();
      DynamoDbEncryptionInterceptor encryptionInterceptor =
        DynamoDbEncryptionInterceptor.builder().tableConfigs(config).build();
      try (
        DynamoDbClient dynamoDbClient = DynamoDbClient
          .builder()
          .overrideConfiguration(overrides ->
            overrides.addExecutionInterceptor(encryptionInterceptor)
          )
          .build()
      ) {
        // 8. Write three users named Smith and one named Svaboda, all for the same tenant. The
        //    selector puts each Smith in a random partition and Svaboda in partition 0.
        //    The searches below are checked by user_id, which every item has because it is the
        //    sort key, so userIdsByLastName records the user_ids written for each last name.
        String tenantId = ExampleUtils.uniquePartitionKey(
          "PartitionSelectorExample"
        );
        Map<String, Set<String>> userIdsByLastName = new HashMap<>();
        for (String lastName : List.of("Smith", "Smith", "Smith", "Svaboda")) {
          String userId = UUID.randomUUID().toString();
          userIdsByLastName
            .computeIfAbsent(lastName, name -> new HashSet<>())
            .add(userId);
          PutItemRequest putRequest = PutItemRequest
            .builder()
            .tableName(tableName)
            .item(
              Map.of(
                "tenant_id",
                AttributeValue.fromS(tenantId),
                "user_id",
                AttributeValue.fromS(userId),
                "last_name",
                AttributeValue.fromS(lastName)
              )
            )
            .build();
          dynamoDbClient.putItem(putRequest);
        }

        // 9. Search for Smith. A Smith item can be in any partition, so send every query that
        //    the table configuration's partitionQueries returns and merge the results.
        List<QueryRequest> smithQueries = config.partitionQueries(
          lastNameQuery(tableName, tenantId, "Smith")
        );
        Set<String> smithUserIds = userIdsByLastName.get("Smith");
        Set<String> smithMatches = queryUserIds(
          dynamoDbClient,
          smithQueries,
          smithUserIds
        );
        assert smithMatches.equals(smithUserIds);

        // 10. Search for Svaboda. The selector always puts a rare name in partition 0, so only
        //     the query for partition 0, the first one that partitionQueries returns, can find
        //     it. The other three would come back empty.
        List<QueryRequest> svabodaQueries = config.partitionQueries(
          lastNameQuery(tableName, tenantId, "Svaboda")
        );
        Set<String> svabodaUserIds = userIdsByLastName.get("Svaboda");
        Set<String> svabodaMatches = queryUserIds(
          dynamoDbClient,
          List.of(svabodaQueries.get(0)),
          svabodaUserIds
        );
        assert svabodaMatches.equals(svabodaUserIds);
      }
    }
  }

  private static QueryRequest lastNameQuery(
    String tableName,
    String tenantId,
    String lastName
  ) {
    return QueryRequest
      .builder()
      .tableName(tableName)
      .indexName(GSI_NAME)
      .keyConditionExpression("last_name = :name AND tenant_id = :tenant")
      .expressionAttributeValues(
        Map.of(
          ":name",
          AttributeValue.fromS(lastName),
          ":tenant",
          AttributeValue.fromS(tenantId)
        )
      )
      .build();
  }

  // Sends each query, reads every page of each with queryPaginator, and returns the user_ids of
  // all the items found. GSIs do not update instantly, so until those are exactly the expected
  // users, it waits and sends the queries again. The library has already removed the items whose
  // beacon matched but whose last name does not, so every returned item is a real match. The
  // attempt count and interval suit a quiet test table; choose your own from how long your GSIs
  // take to update.
  private static Set<String> queryUserIds(
    DynamoDbClient dynamoDbClient,
    List<QueryRequest> partitionQueries,
    Set<String> expectedUserIds
  ) {
    int maxQueryAttempts = 10;
    Duration pollInterval = Duration.ofMillis(200);
    Set<String> userIds = new HashSet<>();
    for (int attempt = 0; attempt < maxQueryAttempts; attempt++) {
      userIds.clear();
      for (QueryRequest partitionQuery : partitionQueries) {
        dynamoDbClient
          .queryPaginator(partitionQuery)
          .items()
          .forEach(item -> userIds.add(item.get("user_id").s()));
      }
      if (userIds.equals(expectedUserIds)) {
        break;
      }
      try {
        Thread.sleep(pollInterval.toMillis());
      } catch (InterruptedException exception) {
        Thread.currentThread().interrupt();
        break;
      }
    }
    return userIds;
  }

  public static void main(String[] args) {
    if (args.length < 4) {
      throw new IllegalArgumentException(
        "To run this example, include tableName as args[0], branchKeyId as args[1], " +
        "branchKeyWrappingKmsKeyArn as args[2], and keyStoreTableName as args[3]"
      );
    }
    String tableName = args[0];
    String branchKeyId = args[1];
    String branchKeyWrappingKmsKeyArn = args[2];
    String keyStoreTableName = args[3];
    putAndQueryItems(
      tableName,
      branchKeyId,
      branchKeyWrappingKmsKeyArn,
      keyStoreTableName
    );
  }
}
