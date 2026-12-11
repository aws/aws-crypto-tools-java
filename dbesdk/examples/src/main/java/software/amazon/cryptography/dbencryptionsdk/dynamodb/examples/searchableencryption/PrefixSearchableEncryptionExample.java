// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.searchableencryption;

import java.time.Duration;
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
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keystore.DynamoDbKeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * This example demonstrates prefix search on an encrypted attribute: finding every user whose last
 * name starts with the letters someone has typed so far, such as "ch" or "chr", without storing or
 * searching the last name in plaintext.
 *
 * <p>A beacon only supports equality: the beacon for "chris" tells you nothing about the beacon for
 * "christopher". To search by prefix, this example stores the first 1, 2, 3 and 4 characters of the
 * last name as separate encrypted attributes, puts a standard beacon on each, and combines the four
 * beacons, in order, into one compound beacon. A search for a prefix of length N then uses
 * begins_with on the compound beacon's first N parts.
 *
 * <p>Each prefix length has its own beacon length. Short prefixes have few possible values and
 * common ones repeat often, so they get short beacons: many prefixes share each beacon value, which
 * hides which prefixes are common. Longer prefixes get longer beacons, so a search returns fewer
 * items whose beacon matches but whose prefix does not. The library removes those items after
 * decrypting them, so the query result only holds real matches.
 *
 * <p>The application computes the four prefix attributes itself. A virtual field cannot be used for
 * them: every one of the four would read the same attribute, last_name, and two virtual fields may
 * not read the same set of attributes.
 *
 * <p>Running this example requires access to a DynamoDB table with the following partition key
 * and sort key:
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "user_id" with type (S)
 * This table must have a Global Secondary Index (GSI) named "LastNamePrefix-index":
 *   - Partition key is named "tenant_id" with type (S)
 *   - Sort key is named "aws_dbe_b_LastNamePrefix" with type (S)
 *
 * <p>The example requires the following ordered input command line parameters:
 *   1. Name of the DynamoDB table that this example writes items to and queries
 *   2. Branch key ID for a branch key that was previously created in your keystore. See the
 *      CreateKeyStoreKeyExample.
 *   3. Branch key wrapping KMS key ARN for the KMS key used to create the branch key with ID
 *      given in parameter 2
 *   4. Name of the DynamoDB table that holds the keystore
 */
public class PrefixSearchableEncryptionExample {

  private static final String GSI_NAME = "LastNamePrefix-index";

  public static void putAndQueryItems(
    String tableName,
    String branchKeyId,
    String branchKeyWrappingKmsKeyArn,
    String keyStoreTableName
  ) {
    // 1. Create one standard beacon per prefix length. Each beacon reads the attribute of the same
    //    name, which the application writes in step 9. They all use the partOnly style, because
    //    they are only searched through the compound beacon in step 3.
    //    The bit lengths below only illustrate the pattern: short beacons on short prefixes, longer
    //    beacons on longer prefixes. Choose yours from the size and spread of your own data, as
    //    described in:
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
      .style(BeaconStyle.partOnly())
      .build();
    StandardBeacon prefix4Beacon = StandardBeacon
      .builder()
      .name("last_name_prefix4")
      .bitLength(6)
      .style(BeaconStyle.partOnly())
      .build();

    // 2. Define one encrypted part per beacon. The prefix labels the part inside the compound
    //    beacon value. No prefix may be the start of another prefix.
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

    // 3. Define the compound beacon. Its one constructor lists the parts from the shortest prefix
    //    to the longest, so the stored value looks like `N1-x~N2-x~N3-xx~N4-xx`. That order is what
    //    makes prefix search work: a search for the first N characters matches on the first N
    //    parts with begins_with. The separator must not appear in any value written into the
    //    compound beacon, and writing an item fails if one does. This example uses '~' because
    //    it does not appear in last names; '.' would fail on a name such as "St. John".
    CompoundBeaconConstructor prefixConstructor = CompoundBeaconConstructor.of(
      CompoundBeaconConstructorPart.required(prefix1Part),
      CompoundBeaconConstructorPart.required(prefix2Part),
      CompoundBeaconConstructorPart.required(prefix3Part),
      CompoundBeaconConstructorPart.required(prefix4Part)
    );
    CompoundBeacon lastNamePrefixBeacon = CompoundBeacon
      .builder()
      .name("LastNamePrefix")
      .separator('~')
      .constructors(prefixConstructor)
      .build();

    // 4. Configure the keystore
    //    These are the same constructions as in BasicSearchableEncryptionExample, which describes
    //    them in more detail.
    // The DynamoDB and AWS KMS clients the keystore uses. Both are optional: without them, the
    // keystore creates its own in the Region of the KMS key ARN. KmsClient.create() and
    // DynamoDbClient.create() use your environment's default Region and credentials instead.
    // The try block closes them when it ends, so everything that uses the keystore stays inside it.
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

      // 5. Create the beacon configuration. It lists every standard beacon, encrypted part and
      //    compound beacon from steps 1 to 3.
      BeaconKeySource beaconKeySource = BeaconKeySource
        .singleBeaconKey(branchKeyId)
        .cacheTtl(Duration.ofSeconds(6000))
        .build();
      BeaconConfig beaconConfig = BeaconConfig
        .builder()
        .standardBeacons(prefix1Beacon, prefix2Beacon, prefix3Beacon, prefix4Beacon)
        .encryptedParts(prefix1Part, prefix2Part, prefix3Part, prefix4Part)
        .compoundBeacons(lastNamePrefixBeacon)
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

      // 7. Decide how each attribute of your items is protected. BasicPutGetExample
      //    explains each action (encryptAndSign, signOnly, signAndIncludeInEncryptionContext,
      //    doNothing), and why the partition and sort keys get none.
      //    The last name and its four prefixes are encrypted, because a beacon may only be defined
      //    on an encrypted attribute. The compound beacon gets no action: the library writes it.
      ItemEncryptionSchema schema = ItemEncryptionSchema
        .builder()
        .partitionKeyName("tenant_id")
        .sortKeyName("user_id")
        .encryptAndSign(
          "last_name",
          "last_name_prefix1",
          "last_name_prefix2",
          "last_name_prefix3",
          "last_name_prefix4"
        )
        .build();

      // 8. Create the DynamoDB Encryption configuration, the interceptor, and a DynamoDB client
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
        // 9. Write one user item per last name, all for the same tenant. The prefix attributes
        //    hold the first 1, 2, 3 and 4 characters of the last name, in lower case so that a
        //    search does not depend on capitalization. A name shorter than a prefix length uses
        //    the whole name for that prefix, so "Li" stores "l", "li", "li" and "li".
        String tenantId = ExampleUtils.uniquePartitionKey("PrefixSearchExample");
        for (String lastName : List.of("Chris", "Christopher", "Charles", "Li")) {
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
            AttributeValue.fromS(lowerCaseName.substring(0, Math.min(1, nameLength))),
            "last_name_prefix2",
            AttributeValue.fromS(lowerCaseName.substring(0, Math.min(2, nameLength))),
            "last_name_prefix3",
            AttributeValue.fromS(lowerCaseName.substring(0, Math.min(3, nameLength))),
            "last_name_prefix4",
            AttributeValue.fromS(lowerCaseName.substring(0, Math.min(4, nameLength)))
          );
          PutItemRequest putRequest = PutItemRequest
            .builder()
            .tableName(tableName)
            .item(item)
            .build();
          dynamoDbClient.putItem(putRequest);
        }

        // 10. Search for last names that start with "ch". The query value lists the plaintext
        //     prefixes for the first two parts, with their part prefixes and the '~' separator,
        //     and the library replaces each plaintext prefix with its beacon before the query is
        //     sent. Chris, Christopher and Charles match; Li does not.
        Set<String> twoCharacterMatches = queryByLastNamePrefix(
          dynamoDbClient,
          tableName,
          tenantId,
          "N1-c~N2-ch",
          3
        );
        assert twoCharacterMatches.equals(Set.of("Chris", "Christopher", "Charles"));

        // 11. Search for last names that start with "chr", using the first three parts. Charles
        //     no longer matches. If Charles's third beacon happens to equal the one for "chr",
        //     DynamoDB returns it, and the library removes it after decrypting it.
        Set<String> threeCharacterMatches = queryByLastNamePrefix(
          dynamoDbClient,
          tableName,
          tenantId,
          "N1-c~N2-ch~N3-chr",
          2
        );
        assert threeCharacterMatches.equals(Set.of("Chris", "Christopher"));
      }
    }
  }

  private static Set<String> queryByLastNamePrefix(
    DynamoDbClient dynamoDbClient,
    String tableName,
    String tenantId,
    String prefixValue,
    int expectedMatchCount
  ) {
    Map<String, String> expressionAttributeNames = Map.of(
      "#prefix",
      "LastNamePrefix"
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

    // GSIs do not update instantly, so if fewer items than expected come back, retry after a
    // short sleep.
    int maxQueryAttempts = 10;
    Duration pollInterval = Duration.ofMillis(20);
    List<Map<String, AttributeValue>> items = List.of();
    for (int attempt = 0; attempt < maxQueryAttempts; attempt++) {
      items = dynamoDbClient.query(queryRequest).items();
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
