// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.enhanced;

import java.util.List;
import software.amazon.awssdk.enhanced.dynamodb.Document;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;
import software.amazon.awssdk.enhanced.dynamodb.model.TransactGetItemsEnhancedRequest;
import software.amazon.awssdk.enhanced.dynamodb.model.TransactWriteItemsEnhancedRequest;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbEncryptionInterceptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient.EnhancedClientSchemas;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.ExampleUtils;
import software.amazon.cryptography.materialproviders.DbeAlgorithmSuite;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsMrkMultiKeyring;

/**
 * This example sets up DynamoDB Encryption for the DynamoDB Enhanced Client and uses the high-level
 * transactWriteItems() and transactGetItems() APIs to demonstrate writing three client-side encrypted
 * items, each modeled by a different annotated class, into a single DynamoDB table in one
 * transaction, and then retrieving and decrypting those items from DynamoDB in one transaction.
 *
 * <p>Running this example requires access to the DynamoDB table whose name is provided in CLI
 * arguments. This table must be configured with the following partition key and sort key:
 *   - Partition key is named "partition_key" with type (S)
 *   - Sort key is named "sort_key" with type (N)
 */
public class SingleTableExample {

  public static void transactPutAndGetItems(String kmsKeyId, String tableName) {
    // 1. Create a keyring. This keyring will be responsible for protecting the data keys that
    //    protect your data. This example creates an AWS KMS keyring with the AWS KMS key that you
    //    want to use. It uses the AWS KMS MRK (multi-Region key) Multi Keyring, as it will
    //    correctly handle both single-Region and multi-Region KMS keys.
    Keyring kmsKeyring = AwsKmsMrkMultiKeyring
      .builder()
      .generator(kmsKeyId)
      .build();

    // 2. Create a Table Schema over each annotated class (see SimpleItem.java, SimpleItem2.java,
    //    and SimpleItem3.java in this directory).
    //    By default, the partition key and sort key will be signed but not encrypted (signOnly)
    //    and all other attributes will be encrypted and signed (encryptAndSign).
    //    If you want a particular attribute other than the keys to be signed but not encrypted,
    //    use the `DynamoDbEncryptionSignOnly` annotation.
    //    If you want a particular attribute to be neither signed nor encrypted (doNothing),
    //    use the `DynamoDbEncryptionDoNothing` annotation.
    TableSchema<SimpleItem> tableSchema1 = TableSchema.fromBean(
      SimpleItem.class
    );
    TableSchema<SimpleItem2> tableSchema2 = TableSchema.fromBean(
      SimpleItem2.class
    );
    TableSchema<SimpleItem3> tableSchema3 = TableSchema.fromBean(
      SimpleItem3.class
    );

    // 3. Decide which attributes are left out of the signature. In your item classes, an attribute
    //    marked as doNothing (with the DynamoDbEncryptionDoNothing annotation or the DoNothingTag)
    //    is already left out. On top of that, you can set a prefix:
    //
    //    - doNothingPrefix(":") is a naming rule. Every attribute whose name starts with this text
    //      is treated as doNothing. The prefix is compared as plain text: it is not a pattern, and
    //      characters such as "*" have no special meaning. It lets you add new unsigned attributes
    //      later just by naming them with the prefix. Pick the prefix before you write any items,
    //      and do not change it afterwards.
    //
    //    Never remove the doNothing marking from an attribute while items that have that attribute
    //    may still be in the table, or reading those items fails. To mark a new attribute as
    //    doNothing, first update every reader, and only then start writing the new attribute.
    //
    //    This example sets the prefix ":". Its item classes already mark ":attribute3" and
    //    ":attribute7" as doNothing; the prefix also lets you add more ":" attributes later without
    //    changing the class annotations.

    // Build the schema from the annotations and the prefix.
    ItemEncryptionSchema schema = EnhancedClientSchemas
      .fromTableSchemas(tableSchema1, tableSchema2, tableSchema3)
      .doNothingPrefix(":")
      .build();

    // 4. Create the DynamoDB Encryption configuration for the table that this example writes to
    DynamoDbTableEncryptionConfig tableConfig = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(tableName)
      .schema(schema)
      .keyring(kmsKeyring)
      // Specifying an algorithm suite is not required,
      // but is done here to demonstrate how to do so.
      // It is recommended to use the
      // `ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384` suite,
      // which includes AES-GCM with key derivation, signing, and key commitment.
      // This is also the default algorithm suite if one is not specified in this configuration.
      // For more information on supported algorithm suites, see:
      //   https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/supported-algorithms.html
      .algorithmSuite(
        DbeAlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384_SYMSIG_HMAC_SHA384
      )
      .build();

    // 5. Create the DynamoDB Encryption Interceptor
    DynamoDbEncryptionInterceptor encryptionInterceptor =
      DynamoDbEncryptionInterceptor.builder().tableConfigs(tableConfig).build();

    // 6. Create a new AWS SDK DynamoDB client using the DynamoDB Encryption Interceptor above
    try (
      DynamoDbClient dynamoDbClient = DynamoDbClient
        .builder()
        .overrideConfiguration(overrides ->
          overrides.addExecutionInterceptor(encryptionInterceptor)
        )
        .build()
    ) {
      // 7. Create the DynamoDbEnhancedClient using the AWS SDK client created above,
      //    and create a table with your modeled class
      DynamoDbEnhancedClient enhancedClient = DynamoDbEnhancedClient
        .builder()
        .dynamoDbClient(dynamoDbClient)
        .build();
      DynamoDbTable<SimpleItem> table1 = enhancedClient.table(
        tableName,
        tableSchema1
      );
      DynamoDbTable<SimpleItem2> table2 = enhancedClient.table(
        tableName,
        tableSchema2
      );
      DynamoDbTable<SimpleItem3> table3 = enhancedClient.table(
        tableName,
        tableSchema3
      );

      // 8. Put three items into your table in a single transaction using the
      //    DynamoDB Enhanced Client. The items will be encrypted client-side
      //    according to your configuration above before they are sent to DynamoDB.
      SimpleItem item1 = new SimpleItem();
      item1.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample1")
      );
      item1.setSortKey(0);
      item1.setAttribute1("item1 encrypt and sign me!");
      item1.setAttribute2("item1 sign me!");
      item1.setAttribute3("item1 ignore me!");

      SimpleItem2 item2 = new SimpleItem2();
      item2.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample2")
      );
      item2.setSortKey(0);
      item2.setAttribute4("item2 encrypt and sign me!");
      item2.setAttribute5("item2 sign me!");
      item2.setAttribute3("item2 ignore me!");

      SimpleItem3 item3 = new SimpleItem3();
      item3.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample3")
      );
      item3.setSortKey(0);
      item3.setAttribute6("item3 encrypt and sign me!");
      item3.setAttribute2("item3 sign me!");
      item3.setAttribute7("item3 sign and include me!");

      // Create an enhanced request that pairs each item with the DynamoDbTable (and so the table
      // schema) to write it with
      TransactWriteItemsEnhancedRequest request =
        TransactWriteItemsEnhancedRequest
          .builder()
          .addPutItem(table1, item1)
          .addPutItem(table2, item2)
          .addPutItem(table3, item3)
          .build();
      enhancedClient.transactWriteItems(request);

      // 9. Get the three items back from the table in a single transaction using
      //    the DynamoDB Enhanced Client. The items will be decrypted client-side,
      //    and you will get back the original items.
      SimpleItem key1 = new SimpleItem();
      key1.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample1")
      );
      key1.setSortKey(0);

      SimpleItem2 key2 = new SimpleItem2();
      key2.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample2")
      );
      key2.setSortKey(0);

      SimpleItem3 key3 = new SimpleItem3();
      key3.setPartitionKey(
        ExampleUtils.uniquePartitionKey("SingleTableExample3")
      );
      key3.setSortKey(0);

      TransactGetItemsEnhancedRequest getRequest =
        TransactGetItemsEnhancedRequest
          .builder()
          .addGetItem(table1, key1)
          .addGetItem(table2, key2)
          .addGetItem(table3, key3)
          .build();
      List<Document> getResult = enhancedClient.transactGetItems(getRequest);

      SimpleItem result1 = getResult.get(0).getItem(table1);
      SimpleItem2 result2 = getResult.get(1).getItem(table2);
      SimpleItem3 result3 = getResult.get(2).getItem(table3);

      // Demonstrate that the original items come back
      assert "item1 encrypt and sign me!".equals(result1.getAttribute1());
      assert "item2 encrypt and sign me!".equals(result2.getAttribute4());
      assert "item3 encrypt and sign me!".equals(result3.getAttribute6());
    }
  }

  public static void main(String[] args) {
    if (args.length < 2) {
      throw new IllegalArgumentException(
        "To run this example, include the kmsKeyId as args[0] and tableName as args[1]"
      );
    }
    String kmsKeyId = args[0];
    String tableName = args[1];
    transactPutAndGetItems(kmsKeyId, tableName);
  }
}
