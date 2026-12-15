// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.keyring;

import java.util.Map;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.ExampleUtils;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkMultiKeyring;

/**
 * This example sets up DynamoDB Encryption for the AWS SDK client using the MRK (multi-Region key)
 * multi-keyring. This keyring takes in multiple AWS KMS MRKs or regular AWS KMS keys (single-Region
 * keys) and uses them to encrypt and decrypt data. Data encrypted using an MRK multi-keyring can be
 * decrypted using any of its component keys. If a component key is an MRK with a replica in a second
 * Region, the replica key can also be used to decrypt data.
 *
 * <p>For more information on MRKs, see
 * https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html
 *
 * <p>For more information on multi-keyrings, see
 * https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/use-multi-keyring.html
 *
 * <p>This example creates a new MRK multi-keyring consisting of one MRK (labeled as the "generator
 * keyring") and one single-Region key (labeled as the only "child keyring"). The MRK also has a
 * replica in a second Region.
 *
 * <p>This example encrypts a test item using the MRK multi-keyring and puts the encrypted item to the
 * provided DynamoDB table. Then, it gets the item from the table and decrypts it using three
 * different configurations:
 *   1. The MRK multi-keyring, where the MRK is used to decrypt
 *   2. Another MRK multi-keyring, where the replica MRK is used to decrypt
 *   3. Another MRK multi-keyring, where the single-Region key that was present
 *      in the original MRK multi-keyring is used to decrypt
 *
 * <p>Running this example requires access to the DynamoDB table whose name is provided in CLI
 * arguments. This table must be configured with the following partition key and sort key:
 *   - Partition key is named "partition_key" with type (S)
 *   - Sort key is named "sort_key" with type (N)
 *
 * <p>This example demonstrates multi-Region use cases. As a result, it requires that you have a
 * default Region set in your AWS client. You can set a default Region through the AWS CLI with
 * `aws configure set region [region-name]`
 * for example:
 * `aws configure set region us-west-2`
 * For more information on using the AWS CLI to set configuration, see
 * https://awscli.amazonaws.com/v2/documentation/api/latest/reference/configure/set.html
 */
public class MultiRegionKeyMultiKeyringExample {

  public static void putAndGetItem(
    String tableName,
    String multiRegionKeyArn,
    String singleRegionKeyArn,
    String multiRegionKeyReplicaArn
  ) {
    // 1. Create a single MRK multi-keyring using the MRK ARN and the single-Region key ARN.
    // Create the multi-keyring, using the MRK as the generator key,
    //   and the single-Region key as a child key.
    // The generator key will generate and encrypt a plaintext data key
    //   and all child keys will only encrypt that same plaintext data key.
    // As such, you must have permission to call kms:GenerateDataKey on your generator key
    //   and permission to call kms:Encrypt on all child keys.
    // For more information, see the AWS documentation on multi-keyrings linked above.
    Keyring awsKmsMultiRegionKeyring = AwsKmsMrkMultiKeyring
      .builder()
      .generator(multiRegionKeyArn)
      .kmsKeyIds(singleRegionKeyArn)
      .build();

    // 2. Decide how each attribute of your items is protected. BasicPutGetExample
    //    explains each action (encryptAndSign, signOnly, signAndIncludeInEncryptionContext,
    //    doNothing), and why the partition and sort keys get none.
    //    Every attribute you write must either have an action or start with the prefix set in the
    //    next step; writing an item with any other attribute fails.

    // 3. Decide which attributes are left out of the signature. Two separate settings do this. They
    //    do different jobs, and you can use either one, both, or neither:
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

    // 4. Create the DynamoDB Encryption configuration for the table that this example writes to.
    DynamoDbTableEncryptionConfig config = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(tableName)
      .schema(schema)
      .keyring(awsKmsMultiRegionKeyring)
      .build();

    // 5. Create the DynamoDB Encryption Interceptor
    DynamoDbEncryptionInterceptor encryptionInterceptor =
      DynamoDbEncryptionInterceptor.builder().tableConfigs(config).build();

    // 6. Create a new AWS SDK DynamoDB client using the DynamoDB Encryption Interceptor above
    try (
      DynamoDbClient dynamoDbClient = DynamoDbClient
        .builder()
        .overrideConfiguration(overrides ->
          overrides.addExecutionInterceptor(encryptionInterceptor)
        )
        .build()
    ) {
      // 7. Put an item into the table using the above client.
      //    Before the item gets sent to DynamoDB, it will be encrypted
      //    client-side using the MRK multi-keyring.
      //    The data key protecting this item will be encrypted
      //    with all the KMS keys in this keyring, so that it can be
      //    decrypted with any one of those KMS keys.
      Map<String, AttributeValue> item = Map.of(
        "partition_key",
        AttributeValue.fromS(
          ExampleUtils.uniquePartitionKey("awsKmsMrkMultiKeyringItem")
        ),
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

      // 8. Get the item back from the table using the client.
      //    The client will decrypt the item client-side using the MRK
      //    and return the original item.
      //    Since the generator key is the first available key in the keyring,
      //    that is the KMS key that will be used to decrypt this item.
      Map<String, AttributeValue> keyToGet = Map.of(
        "partition_key",
        AttributeValue.fromS(
          ExampleUtils.uniquePartitionKey("awsKmsMrkMultiKeyringItem")
        ),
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

      // 9. Create an MRK keyring using the replica MRK ARN.
      //    This keyring demonstrates that the replica MRK
      //    can decrypt data created with the original MRK,
      //    even when the replica MRK was not present in the
      //    encrypting multi-keyring.
      Keyring onlyReplicaKeyMultiRegionKeyring = AwsKmsMrkMultiKeyring
        .builder()
        .kmsKeyIds(multiRegionKeyReplicaArn)
        .build();

      // 10. Create a new configuration and client using the MRK keyring.
      //     This is the same setup as above, except this example provides the MRK keyring to
      //     the configuration.
      DynamoDbTableEncryptionConfig onlyReplicaKeyConfig =
        DynamoDbTableEncryptionConfig
          .builder()
          .tableName(tableName)
          .schema(schema)
          // Only replica keyring added here
          .keyring(onlyReplicaKeyMultiRegionKeyring)
          .build();

      DynamoDbEncryptionInterceptor onlyReplicaKeyEncryptionInterceptor =
        DynamoDbEncryptionInterceptor
          .builder()
          .tableConfigs(onlyReplicaKeyConfig)
          .build();

      try (
        DynamoDbClient onlyReplicaKeyDynamoDbClient = DynamoDbClient
          .builder()
          .overrideConfiguration(overrides ->
            overrides.addExecutionInterceptor(
              onlyReplicaKeyEncryptionInterceptor
            )
          )
          .build()
      ) {
        // 11. Get the item back from the table using the client configured with the replica.
        //     The client will decrypt the item client-side using the replica MRK
        //     and return the original item.
        Map<String, AttributeValue> onlyReplicaKeyItemKey = Map.of(
          "partition_key",
          AttributeValue.fromS(
            ExampleUtils.uniquePartitionKey("awsKmsMrkMultiKeyringItem")
          ),
          "sort_key",
          AttributeValue.fromN("0")
        );
        GetItemRequest onlyReplicaKeyGetRequest = GetItemRequest
          .builder()
          .key(onlyReplicaKeyItemKey)
          .tableName(tableName)
          .build();

        GetItemResponse onlyReplicaKeyGetResponse =
          onlyReplicaKeyDynamoDbClient.getItem(onlyReplicaKeyGetRequest);

        // Demonstrate that GetItem succeeded and returned the decrypted item
        Map<String, AttributeValue> onlyReplicaKeyReturnedItem =
          onlyReplicaKeyGetResponse.item();
        assert onlyReplicaKeyReturnedItem
          .get("sensitive_data")
          .s()
          .equals("encrypt and sign me!");

        // 12. Create an MRK multi-keyring that uses only the single-Region key ARN.
        //     This keyring demonstrates that the single-Region key
        //     can decrypt data created with the MRK multi-keyring,
        //     because the single-Region key is in the keyring that encrypted the item.
        Keyring onlySingleRegionKeyKeyring = AwsKmsMrkMultiKeyring
          .builder()
          .kmsKeyIds(singleRegionKeyArn)
          .build();

        // 13. Create a new configuration and client using this keyring.
        //     This is the same setup as above, except that the configuration uses this keyring.
        DynamoDbTableEncryptionConfig onlySingleRegionKeyConfig =
          DynamoDbTableEncryptionConfig
            .builder()
            .tableName(tableName)
            .schema(schema)
            // Only the keyring with the single-Region key is added here
            .keyring(onlySingleRegionKeyKeyring)
            .build();

        DynamoDbEncryptionInterceptor onlySingleRegionKeyEncryptionInterceptor =
          DynamoDbEncryptionInterceptor
            .builder()
            .tableConfigs(onlySingleRegionKeyConfig)
            .build();

        try (
          DynamoDbClient onlySingleRegionKeyDynamoDbClient = DynamoDbClient
            .builder()
            .overrideConfiguration(overrides ->
              overrides.addExecutionInterceptor(
                onlySingleRegionKeyEncryptionInterceptor
              )
            )
            .build()
        ) {
          // 14. Get the item back from the table using the client configured with the
          //     keyring that uses only the single-Region key.
          //     The client will decrypt the item client-side using the single-Region key
          //     and return the original item.
          Map<String, AttributeValue> onlySingleRegionKeyItemKey = Map.of(
            "partition_key",
            AttributeValue.fromS(
              ExampleUtils.uniquePartitionKey("awsKmsMrkMultiKeyringItem")
            ),
            "sort_key",
            AttributeValue.fromN("0")
          );
          GetItemRequest onlySingleRegionKeyGetRequest = GetItemRequest
            .builder()
            .key(onlySingleRegionKeyItemKey)
            .tableName(tableName)
            .build();

          GetItemResponse onlySingleRegionKeyGetResponse =
            onlySingleRegionKeyDynamoDbClient.getItem(
              onlySingleRegionKeyGetRequest
            );

          // Demonstrate that GetItem succeeded and returned the decrypted item
          Map<String, AttributeValue> onlySingleRegionKeyReturnedItem =
            onlySingleRegionKeyGetResponse.item();
          assert onlySingleRegionKeyReturnedItem
            .get("sensitive_data")
            .s()
            .equals("encrypt and sign me!");
        }
      }
    }
  }

  public static void main(String[] args) {
    if (args.length < 4) {
      throw new IllegalArgumentException(
        "To run this example, include the table name, multiRegionKeyArn, singleRegionKeyArn, and multiRegionKeyReplicaArn in args"
      );
    }
    String tableName = args[0];
    String multiRegionKeyArn = args[1];
    String singleRegionKeyArn = args[2];
    String multiRegionKeyReplicaArn = args[3];
    putAndGetItem(
      tableName,
      multiRegionKeyArn,
      singleRegionKeyArn,
      multiRegionKeyReplicaArn
    );
  }
}
