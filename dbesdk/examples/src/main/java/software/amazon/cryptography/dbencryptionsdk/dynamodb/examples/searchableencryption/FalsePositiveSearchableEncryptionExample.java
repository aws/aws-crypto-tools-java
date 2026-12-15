// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.searchableencryption;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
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
 * This example demonstrates how a beacon search returns only real matches, even though different
 * values can share a beacon.
 *
 * <p>A beacon is a keyed hash of an attribute's plaintext value, shortened to the number of bits
 * that you configure. Because it is shortened, several different values map to the same beacon.
 * A query on a beacon therefore makes DynamoDB return every item whose beacon matches, including
 * items whose value is different. These are called false positives. The library decrypts every
 * returned item, checks it against the query's condition on the plaintext value, and removes the
 * items that do not match, so your application only sees real matches.
 *
 * <p>The beacon length is a tradeoff:
 *   - A shorter beacon maps more values onto each beacon value. That hides which values are
 *     common, but every query returns more false positives, which DynamoDB reads and the library
 *     decrypts and discards.
 *   - A longer beacon returns fewer false positives, so queries are faster, but the number of
 *     items behind each beacon value follows the number of items behind each plaintext value more
 *     closely, so common values are easier to spot.
 * Choose the length from the size and spread of your own data, as described in:
 *   https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/choosing-beacon-length.html
 *
 * <p>Running this example requires access to a DynamoDB table with the following partition key
 * and sort key:
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "user_id" with type (S)
 * This table must have a Global Secondary Index (GSI) named "Email-index":
 *   - Partition key is named "aws_dbe_b_email" with type (S)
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
public class FalsePositiveSearchableEncryptionExample {

  private static final String GSI_NAME = "Email-index";

  public static void putAndQueryItems(
    String tableName,
    String branchKeyId,
    String branchKeyWrappingKmsKeyArn,
    String keyStoreTableName
  ) {
    // 1. Create a standard beacon on the email attribute. This example uses a 1-bit beacon, so
    //    there are only two beacon values, and of the three emails written in step 7 at least two
    //    share one. A real email beacon is much longer; the short length here only makes the
    //    false positives certain.
    StandardBeacon emailBeacon = StandardBeacon
      .builder()
      .name("email")
      .bitLength(1)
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

      // 3. Create the beacon configuration
      BeaconKeySource beaconKeySource = BeaconKeySource
        .singleBeaconKey(branchKeyId)
        .cacheTtl(Duration.ofSeconds(6000))
        .build();
      BeaconConfig beaconConfig = BeaconConfig
        .builder()
        .standardBeacons(emailBeacon)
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
      //    action, and why the partition and sort keys get none. The email is encrypted, because
      //    a beacon may only be defined on an encrypted attribute.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("tenant_id")
        .sortKeyName("user_id")
        .encryptAndSign("email")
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
        // 7. Write one user item per email, all for the same tenant. The searches below are
        //    checked by user_id, which every item has because it is the sort key, so
        //    userIdsByEmail records the user_id written for each email.
        String tenantId = ExampleUtils.uniquePartitionKey(
          "FalsePositiveExample"
        );
        List<String> emails = List.of(
          "alex@example.com",
          "jane@example.com",
          "alice@example.com"
        );
        Map<String, String> userIdsByEmail = new HashMap<>();
        for (String email : emails) {
          String userId = UUID.randomUUID().toString();
          userIdsByEmail.put(email, userId);
          PutItemRequest putRequest = PutItemRequest
            .builder()
            .tableName(tableName)
            .item(
              Map.of(
                "tenant_id",
                AttributeValue.fromS(tenantId),
                "user_id",
                AttributeValue.fromS(userId),
                "email",
                AttributeValue.fromS(email)
              )
            )
            .build();
          dynamoDbClient.putItem(putRequest);
        }

        // 8. Show that a search for one of these emails also finds another email's item.
        //    DynamoDB finds an item by its stored beacon, the aws_dbe_b_email attribute, not by
        //    the email itself. The encrypting client removes these extra items before it returns,
        //    so its results never show them. A DynamoDB client without the encryption interceptor
        //    returns items exactly as they are stored, beacon included. This scan reads this
        //    tenant's items that way and counts how many items share each beacon value. Two items
        //    sharing a value means a search for either email makes DynamoDB return both: the real
        //    match and a false positive.
        try (DynamoDbClient clientWithoutInterceptor = DynamoDbClient.create()) {
          ScanRequest tenantScan = ScanRequest
            .builder()
            .tableName(tableName)
            .filterExpression("tenant_id = :tenant")
            .expressionAttributeValues(
              Map.of(":tenant", AttributeValue.fromS(tenantId))
            )
            .consistentRead(true)
            .build();
          Map<String, Long> itemCountsByEmailBeacon = clientWithoutInterceptor
            .scanPaginator(tenantScan)
            .items()
            .stream()
            .collect(
              Collectors.groupingBy(
                item -> item.get("aws_dbe_b_email").s(),
                Collectors.counting()
              )
            );
          assert itemCountsByEmailBeacon.values().stream().anyMatch(count -> count >= 2);
        }

        // 9. Search for each email with the encrypting client. DynamoDB returns every item of
        //    this tenant whose email beacon matches, including the false positives from step 8.
        //    The library removes those after decrypting them, so each search returns exactly the
        //    one user with that email.
        for (String email : emails) {
          Set<String> expectedUserIds = Set.of(userIdsByEmail.get(email));
          Set<String> matches = queryUserIdsByEmail(
            dynamoDbClient,
            tableName,
            tenantId,
            email,
            expectedUserIds
          );
          assert matches.equals(expectedUserIds);
        }
      }
    }
  }

  private static Set<String> queryUserIdsByEmail(
    DynamoDbClient dynamoDbClient,
    String tableName,
    String tenantId,
    String email,
    Set<String> expectedUserIds
  ) {
    QueryRequest queryRequest = QueryRequest
      .builder()
      .tableName(tableName)
      .indexName(GSI_NAME)
      .keyConditionExpression("email = :email AND tenant_id = :tenant")
      .expressionAttributeValues(
        Map.of(
          ":email",
          AttributeValue.fromS(email),
          ":tenant",
          AttributeValue.fromS(tenantId)
        )
      )
      .build();

    // GSIs do not update instantly, so retry until the query returns exactly the expected users.
    // The library has already removed the items whose beacon matched but whose email does not, so
    // every returned item is a real match. The attempt count and interval suit a quiet test
    // table; choose your own from how long your GSIs take to update.
    int maxQueryAttempts = 10;
    Duration pollInterval = Duration.ofMillis(200);
    Set<String> userIds = Set.of();
    for (int attempt = 0; attempt < maxQueryAttempts; attempt++) {
      userIds = dynamoDbClient
        .query(queryRequest)
        .items()
        .stream()
        .map(item -> item.get("user_id").s())
        .collect(Collectors.toSet());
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
