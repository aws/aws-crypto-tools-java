// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.searchableencryption;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.ExampleUtils;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * This example demonstrates beacon partitions: splitting each beacon value over several
 * partitions so that common values are harder to spot, and the extra queries that a search then
 * needs.
 *
 * <p>The same plaintext value always produces the same beacon. So the number of items behind
 * each beacon value matches the number of items behind each plaintext value, and anyone who can
 * read the table can see which beacon values are common. For skewed data such as names, that is
 * enough to guess which values they are. With partitions, the library mixes a partition number
 * into each beacon, so the same value produces a different beacon in each partition. The items
 * for a common value are split over several beacon values, and the counts no longer stand out.
 * The partition number is not stored in the item and cannot be read from the beacon.
 *
 * <p>The library picks a partition for each item that it writes. By default it picks one at
 * random, which splits a common value most evenly. PartitionSelectorSearchableEncryptionExample
 * shows how to pick it yourself.
 *
 * <p>Partitions also make related attributes harder to link. Here display_name usually copies
 * first_name, so without partitions both attributes of an item would always have the same pair of
 * beacons for the same name, and someone could match the two beacons up across items. With
 * partitions, the same name gives a different pair in each partition.
 *
 * <p>The cost is on the read path. A query whose key condition uses a partitioned beacon has to
 * be sent once for each partition, so one search becomes as many requests as there are
 * partitions, and you merge the results. A search that normally returns one item pays the most:
 * with 4 partitions, three of the four requests come back empty. The number of requests is fixed
 * by the configuration, so you can plan for it. Reading an item by its partition key and sort
 * key, and a Scan, still take one request each: a Scan filter on a partitioned beacon matches the
 * value in every partition.
 *
 * <p>When to partition: a searchable attribute whose values are skewed, that you search with
 * queries rather than only read by key, and where shortening the beacon would either still leave
 * common values visible or return too many false positives. Two measures help you decide on your
 * own data:
 *   - The coefficient of variation (CV) of the number of items per beacon value. Under 10% is
 *     very even and over 30% is skewed enough for common values to stand out.
 *   - k-anonymity: the smallest number of distinct plaintext values that share a beacon value.
 * A common target is a CV under 20% and a k-anonymity over 50. Partitioning helps little for an
 * attribute that is already evenly spread, such as a random UUID, or one that you mostly read by
 * key. An attribute with only a few possible values, such as a status, gains little from either
 * the beacon length or partitions.
 *
 * <p>How many partitions: take the number of requests that your latency budget allows per search
 * as the upper limit, and pick the smallest count that reaches your CV and k-anonymity targets.
 * Each extra partition adds a request to every search on that beacon.
 *
 * <p>Running this example requires access to a DynamoDB table with the following partition key
 * and sort key:
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "user_id" with type (S)
 * This table must have a Global Secondary Index (GSI) named "FirstName-index":
 *   - Partition key is named "aws_dbe_b_first_name" with type (S)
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
public class PartitionedBeaconSearchableEncryptionExample {

  private static final String GSI_NAME = "FirstName-index";

  public static void putAndSearchItems(
    String tableName,
    String branchKeyId,
    String branchKeyWrappingKmsKeyArn,
    String keyStoreTableName
  ) {
    // 1. Create a standard beacon on each name attribute. Neither sets numberOfPartitions, so both
    //    use the beacon configuration's default in step 3, which is its maximum of 4 partitions.
    StandardBeacon firstNameBeacon = StandardBeacon
      .builder()
      .name("first_name")
      .bitLength(10)
      .build();
    StandardBeacon displayNameBeacon = StandardBeacon
      .builder()
      .name("display_name")
      .bitLength(10)
      .build();

    // 2. Configure the keystore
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

      // 3. Create the beacon configuration with 4 partitions. No partition selector is set, so
      //    the library puts each item in a random partition. maximumNumberOfPartitions can be
      //    raised later; a beacon's own numberOfPartitions normally cannot change once items are
      //    written with it.
      BeaconKeySource beaconKeySource = BeaconKeySource
        .singleBeaconKey(branchKeyId)
        .cacheTtl(Duration.ofSeconds(6000))
        .build();
      BeaconConfig beaconConfig = BeaconConfig
        .builder()
        .standardBeacons(firstNameBeacon, displayNameBeacon)
        .maximumNumberOfPartitions(4)
        .keyStore(keyStore)
        .keySource(beaconKeySource)
        .build();

      // 4. Create a Hierarchical Keyring
      //    This is the same configuration as in BasicSearchableEncryptionExample.
      Keyring kmsKeyring = AwsKmsHierarchicalKeyring
        .builder()
        .branchKeyId(branchKeyId)
        .keyStore(keyStore)
        .ttl(Duration.ofSeconds(6000))
        .build();

      // 5. Decide how each attribute of your items is protected. BasicPutGetExample explains each
      //    action, and why the partition and sort keys get none. Both names are encrypted,
      //    because a beacon may only be defined on an encrypted attribute.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("tenant_id")
        .sortKeyName("user_id")
        .encryptAndSign("first_name", "display_name")
        .build();

      // 6. Create the DynamoDB Encryption configuration, the interceptor, and a DynamoDB client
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
        // 7. Write three users named Chris and one named Alex, all for the same tenant. Each
        //    display name copies the first name. Each item goes to a random partition, so the
        //    three Chris items are likely to have different first_name beacons. The searches
        //    below are checked by user_id, which every item has because it is the sort key, so
        //    userIds records the user_id of each item in the order written.
        String tenantId = ExampleUtils.uniquePartitionKey(
          "PartitionedBeaconExample"
        );
        List<String> userIds = new ArrayList<>();
        for (String firstName : List.of("Chris", "Chris", "Chris", "Alex")) {
          String userId = UUID.randomUUID().toString();
          userIds.add(userId);
          PutItemRequest putRequest = PutItemRequest
            .builder()
            .tableName(tableName)
            .item(
              Map.of(
                "tenant_id",
                AttributeValue.fromS(tenantId),
                "user_id",
                AttributeValue.fromS(userId),
                "first_name",
                AttributeValue.fromS(firstName),
                "display_name",
                AttributeValue.fromS(firstName)
              )
            )
            .build();
          dynamoDbClient.putItem(putRequest);
        }

        // 8. Search the GSI for users named Chris. The table configuration's partitionQueries
        //    returns one request per partition, here 4, each with its partition number filled in;
        //    it does not call DynamoDB itself. Send each one, read all of its pages, and merge the
        //    results.
        QueryRequest firstNameQuery = QueryRequest
          .builder()
          .tableName(tableName)
          .indexName(GSI_NAME)
          .keyConditionExpression("first_name = :name AND tenant_id = :tenant")
          .expressionAttributeValues(
            Map.of(
              ":name",
              AttributeValue.fromS("Chris"),
              ":tenant",
              AttributeValue.fromS(tenantId)
            )
          )
          .build();
        List<QueryRequest> partitionQueries = config.partitionQueries(
          firstNameQuery
        );
        assert partitionQueries.size() == 4;
        Set<String> chrisUserIds = Set.copyOf(userIds.subList(0, 3));
        Set<String> chrisMatches = queryUserIdsInAllPartitions(
          dynamoDbClient,
          partitionQueries,
          chrisUserIds
        );
        assert chrisMatches.equals(chrisUserIds);

        // 9. Read one item by its partition key and sort key. This does not use a beacon, so it
        //    is one request, as without partitions.
        GetItemRequest getRequest = GetItemRequest
          .builder()
          .tableName(tableName)
          .key(
            Map.of(
              "tenant_id",
              AttributeValue.fromS(tenantId),
              "user_id",
              AttributeValue.fromS(userIds.get(3))
            )
          )
          .consistentRead(true)
          .build();
        Map<String, AttributeValue> alexItem = dynamoDbClient
          .getItem(getRequest)
          .item();
        assert alexItem.get("first_name").s().equals("Alex");

        // 10. Scan for users whose display name is Chris. A Scan reads the whole table, so it
        //     needs no request per partition: the library rewrites the filter to match the
        //     display_name beacon of every partition. Use scanPaginator to read every page.
        ScanRequest displayNameScan = ScanRequest
          .builder()
          .tableName(tableName)
          .filterExpression("tenant_id = :tenant AND display_name = :name")
          .expressionAttributeValues(
            Map.of(
              ":name",
              AttributeValue.fromS("Chris"),
              ":tenant",
              AttributeValue.fromS(tenantId)
            )
          )
          .consistentRead(true)
          .build();
        Set<String> scannedUserIds = dynamoDbClient
          .scanPaginator(displayNameScan)
          .items()
          .stream()
          .map(item -> item.get("user_id").s())
          .collect(Collectors.toSet());
        assert scannedUserIds.equals(chrisUserIds);
      }
    }
  }

  // Sends every per-partition query, reads every page of each with queryPaginator, and returns
  // the user_ids of all the items found. GSIs do not update instantly, so until those are exactly
  // the expected users, it waits and sends all the queries again. The library has already removed
  // the items whose beacon matched but whose first name does not, so every returned item is a real
  // match. The attempt count and interval suit a quiet test table; choose your own from how long
  // your GSIs take to update.
  private static Set<String> queryUserIdsInAllPartitions(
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
    putAndSearchItems(
      tableName,
      branchKeyId,
      branchKeyWrappingKmsKeyArn,
      keyStoreTableName
    );
  }
}
