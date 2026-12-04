// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.searchableencryption;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconStyle;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeaconConstructorPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.ExampleUtils;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * This example demonstrates prefix search on a very large table: longer prefixes so that a search
 * for a specific name stays selective, and partitions on the short prefixes only.
 *
 * <p>PrefixSearchableEncryptionExample shows the pattern with prefixes of 1 to 4 characters. In a
 * table with hundreds of millions of users, a common 4-character prefix can match over a million
 * of them, and a search for one person returns every item whose beacon matches, which DynamoDB
 * reads and the library decrypts and discards. This example adds prefixes of 10 and 12
 * characters with longer beacons. Far fewer names share a 12-character prefix, so a search on it
 * returns a small set.
 *
 * <p>The short prefixes have few possible values, and the common ones repeat often, so their
 * beacons are where common values stand out. This example splits the 1- and 2-character beacons
 * over 4 partitions, which PartitionedBeaconSearchableEncryptionExample explains, and gives the
 * longer beacons one partition each. Because partitions hide common values, they can also let you
 * keep a beacon longer, with fewer false positives, at the same level of protection.
 *
 * <p>A search on the compound beacon needs one request for each partition of the parts that its
 * value uses. Every search value here starts with the 1- and 2-character parts, so every search
 * takes 4 requests.
 *
 * <p>Running this example requires access to a DynamoDB table with the following partition key
 * and sort key:
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "user_id" with type (S)
 * This table must have a Global Secondary Index (GSI) named "LastNameLongPrefix-index":
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "aws_dbe_b_LastNameLongPrefix" with type (S)
 *
 * <p>The example requires the following ordered input command line parameters:
 *   1. Name of the DynamoDB table that this example writes items to and queries
 *   2. Branch key ID for a branch key that was previously created in your keystore. See the
 *      CreateKeyStoreKeyExample.
 *   3. Branch key wrapping KMS key ARN for the KMS key used to create the branch key with ID
 *      given in parameter 2
 *   4. Name of the DynamoDB table that holds the keystore
 */
public class LongPrefixSearchableEncryptionExample {

  private static final String GSI_NAME = "LastNameLongPrefix-index";

  public static void putAndQueryItems(
    String tableName,
    String branchKeyId,
    String branchKeyWrappingKmsKeyArn,
    String keyStoreTableName
  ) {
    // 1. Create one standard beacon per prefix length, as in PrefixSearchableEncryptionExample.
    //    The 1- and 2-character beacons do not set numberOfPartitions, so they use the default of
    //    the beacon configuration in step 5: all 4 partitions. The longer beacons set one
    //    partition each. The bit lengths only illustrate the pattern; choose yours from the size
    //    and spread of your own data, as described in:
    //      https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/choosing-beacon-length.html
    StandardBeacon prefix1Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix1")
      .bitLength(2)
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix2Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix2")
      .bitLength(2)
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix3Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix3")
      .bitLength(5)
      .numberOfPartitions(1)
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix4Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix4")
      .bitLength(6)
      .numberOfPartitions(1)
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix10Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix10")
      .bitLength(16)
      .numberOfPartitions(1)
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix12Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix12")
      .bitLength(20)
      .numberOfPartitions(1)
      .style(BeaconStyle.partOnly())
      .build();

    // 2. Define one encrypted part per beacon. No prefix may be the start of another prefix.
    EncryptedPart prefix1Part = EncryptedPart
      .builder()
      .beacon(prefix1Beacon)
      .prefix("N1-")
      .build();
    EncryptedPart prefix2Part = EncryptedPart
      .builder()
      .beacon(prefix2Beacon)
      .prefix("N2-")
      .build();
    EncryptedPart prefix3Part = EncryptedPart
      .builder()
      .beacon(prefix3Beacon)
      .prefix("N3-")
      .build();
    EncryptedPart prefix4Part = EncryptedPart
      .builder()
      .beacon(prefix4Beacon)
      .prefix("N4-")
      .build();
    EncryptedPart prefix10Part = EncryptedPart
      .builder()
      .beacon(prefix10Beacon)
      .prefix("N10-")
      .build();
    EncryptedPart prefix12Part = EncryptedPart
      .builder()
      .beacon(prefix12Beacon)
      .prefix("N12-")
      .build();

    // 3. Define the compound beacon, with the parts from the shortest prefix to the longest, so a
    //    search for a prefix matches on the first parts with begins_with. '~' is the separator
    //    because it does not appear in last names.
    CompoundBeaconConstructor prefixConstructor = CompoundBeaconConstructor.of(
      CompoundBeaconConstructorPart.required(prefix1Part),
      CompoundBeaconConstructorPart.required(prefix2Part),
      CompoundBeaconConstructorPart.required(prefix3Part),
      CompoundBeaconConstructorPart.required(prefix4Part),
      CompoundBeaconConstructorPart.required(prefix10Part),
      CompoundBeaconConstructorPart.required(prefix12Part)
    );
    CompoundBeacon lastNamePrefixBeacon = CompoundBeacon
      .builder()
      .name("LastNameLongPrefix")
      .separator('~')
      .constructors(prefixConstructor)
      .build();

    // 4. Configure the keystore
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

      // 5. Create the beacon configuration with up to 4 partitions. It lists every standard
      //    beacon, encrypted part and compound beacon from steps 1 to 3. No partition selector is
      //    set, so the library puts each item in a random partition.
      BeaconKeySource beaconKeySource = BeaconKeySource
        .singleBeaconKey(branchKeyId)
        .cacheTtl(Duration.ofSeconds(6000))
        .build();
      BeaconConfig beaconConfig = BeaconConfig
        .builder()
        .standardBeacons(
          prefix1Beacon,
          prefix2Beacon,
          prefix3Beacon,
          prefix4Beacon,
          prefix10Beacon,
          prefix12Beacon
        )
        .encryptedParts(
          prefix1Part,
          prefix2Part,
          prefix3Part,
          prefix4Part,
          prefix10Part,
          prefix12Part
        )
        .compoundBeacons(lastNamePrefixBeacon)
        .maximumNumberOfPartitions(4)
        .keyStore(keyStore)
        .keySource(beaconKeySource)
        .build();

      // 6. Create a Hierarchical Keyring
      //    This is the same configuration as in BasicSearchableEncryptionExample.
      Keyring kmsKeyring = AwsKmsHierarchicalKeyring
        .builder()
        .branchKeyId(branchKeyId)
        .keyStore(keyStore)
        .ttl(Duration.ofSeconds(6000))
        .build();

      // 7. Decide how each attribute of your items is protected. BasicPutGetExample explains each
      //    action, and why the partition and sort keys get none. The last name and its prefixes
      //    are encrypted, because a beacon may only be defined on an encrypted attribute. The
      //    compound beacon gets no action: the library writes it.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("tenant_id")
        .sortKeyName("user_id")
        .encryptAndSign(
          "last_name",
          "last_name_prefix1",
          "last_name_prefix2",
          "last_name_prefix3",
          "last_name_prefix4",
          "last_name_prefix10",
          "last_name_prefix12"
        )
        .build();

      // 8. Create the DynamoDB Encryption configuration, the interceptor, a DynamoDB client that
      //    uses it, and a transforms client for building the per-partition queries.
      DynamoDbTableEncryptionConfig config = DynamoDbTableEncryptionConfig
        .builder()
        .tableName(tableName)
        .schema(schema)
        .keyring(kmsKeyring)
        .beaconConfig(beaconConfig)
        .build();
      DynamoDbEncryptionInterceptor encryptionInterceptor =
        DynamoDbEncryptionInterceptor.builder().tableConfigs(config).build();
      DynamoDbEncryptionTransforms transformClient =
        DynamoDbEncryptionTransforms.builder().tableConfigs(config).build();
      try (
        DynamoDbClient dynamoDbClient = DynamoDbClient
          .builder()
          .overrideConfiguration(overrides ->
            overrides.addExecutionInterceptor(encryptionInterceptor)
          )
          .build()
      ) {
        // 9. Write one user item per last name, all for the same tenant. Each prefix attribute
        //    holds the first characters of the last name in lower case. A name shorter than a
        //    prefix length uses the whole name for that prefix.
        String tenantId = ExampleUtils.uniquePartitionKey(
          "LongPrefixSearchExample"
        );
        List<String> lastNames = List.of(
          "Christopherson",
          "Christophers",
          "Christopher",
          "Chris"
        );
        for (String lastName : lastNames) {
          String lowerCaseName = lastName.toLowerCase(Locale.ROOT);
          int nameLength = lowerCaseName.length();
          Map<String, AttributeValue> item = Map.of(
            "tenant_id",
            AttributeValue.fromS(tenantId),
            "user_id",
            AttributeValue.fromS(UUID.randomUUID().toString()),
            "last_name",
            AttributeValue.fromS(lastName),
            "last_name_prefix1",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(1, nameLength))
            ),
            "last_name_prefix2",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(2, nameLength))
            ),
            "last_name_prefix3",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(3, nameLength))
            ),
            "last_name_prefix4",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(4, nameLength))
            ),
            "last_name_prefix10",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(10, nameLength))
            ),
            "last_name_prefix12",
            AttributeValue.fromS(
              lowerCaseName.substring(0, Math.min(12, nameLength))
            )
          );
          PutItemRequest putRequest = PutItemRequest
            .builder()
            .tableName(tableName)
            .item(item)
            .build();
          dynamoDbClient.putItem(putRequest);
        }

        // 10. Search for last names that start with "ch", using the first two parts. All four
        //     names match.
        Set<String> twoCharacterMatches = queryByLastNamePrefix(
          dynamoDbClient,
          transformClient,
          tableName,
          tenantId,
          "N1-c~N2-ch",
          4
        );
        assert twoCharacterMatches.equals(Set.copyOf(lastNames));

        // 11. Search for last names that start with "christophers", using all six parts. Only
        //     Christopherson and Christophers match: Christopher is one character too short.
        Set<String> twelveCharacterMatches = queryByLastNamePrefix(
          dynamoDbClient,
          transformClient,
          tableName,
          tenantId,
          "N1-c~N2-ch~N3-chr~N4-chri~N10-christophe~N12-christophers",
          2
        );
        assert twelveCharacterMatches.equals(
          Set.of("Christopherson", "Christophers")
        );
      }
    }
  }

  private static Set<String> queryByLastNamePrefix(
    DynamoDbClient dynamoDbClient,
    DynamoDbEncryptionTransforms transformClient,
    String tableName,
    String tenantId,
    String prefixValue,
    int expectedMatchCount
  ) {
    Map<String, String> expressionAttributeNames = Map.of(
      "#prefix",
      "LastNameLongPrefix"
    );
    Map<String, AttributeValue> expressionAttributeValues = Map.of(
      ":tenant",
      AttributeValue.fromS(tenantId),
      ":prefix",
      AttributeValue.fromS(prefixValue)
    );
    QueryRequest queryRequest = QueryRequest
      .builder()
      .tableName(tableName)
      .indexName(GSI_NAME)
      .keyConditionExpression(
        "tenant_id = :tenant AND begins_with(#prefix, :prefix)"
      )
      .expressionAttributeNames(expressionAttributeNames)
      .expressionAttributeValues(expressionAttributeValues)
      .build();

    // The 1- and 2-character parts have 4 partitions, so partitionQueries returns 4 requests.
    // Send each, read all of its pages, and merge the results. GSIs do not update instantly, so
    // if fewer items than expected come back, wait briefly and send them all again.
    List<QueryRequest> partitionQueries = transformClient.partitionQueries(
      queryRequest
    );
    assert partitionQueries.size() == 4;
    int maxQueryAttempts = 10;
    Duration pollInterval = Duration.ofMillis(20);
    List<Map<String, AttributeValue>> items = new ArrayList<>();
    for (int attempt = 0; attempt < maxQueryAttempts; attempt++) {
      items.clear();
      for (QueryRequest partitionQuery : partitionQueries) {
        dynamoDbClient
          .queryPaginator(partitionQuery)
          .items()
          .forEach(items::add);
      }
      if (items.size() >= expectedMatchCount) {
        break;
      }
      try {
        Thread.sleep(pollInterval.toMillis());
      } catch (InterruptedException exception) {
        Thread.currentThread().interrupt();
        break;
      }
    }
    return items
      .stream()
      .map(item -> item.get("last_name").s())
      .collect(Collectors.toSet());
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
