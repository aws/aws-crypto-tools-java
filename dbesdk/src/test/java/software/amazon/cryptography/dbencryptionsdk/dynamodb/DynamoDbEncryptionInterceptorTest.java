// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.AwsRequestOverrideConfiguration;
import software.amazon.awssdk.awscore.util.AwsHeader;
import software.amazon.awssdk.core.ClientType;
import software.amazon.awssdk.core.SdkRequest;
import software.amazon.awssdk.core.SdkResponse;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.InterceptorContext;
import software.amazon.awssdk.core.interceptor.SdkExecutionAttribute;
import software.amazon.awssdk.http.SdkHttpResponse;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.DescribeTableRequest;
import software.amazon.awssdk.services.dynamodb.model.DescribeTableResponse;
import software.amazon.awssdk.services.dynamodb.model.DynamoDbResponseMetadata;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanResponse;
import software.amazon.awssdk.services.dynamodb.model.WriteRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptorException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransformsException;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

class DynamoDbEncryptionInterceptorTest {

  private static final String TABLE = "orders";
  private static final ItemEncryptionSchema SCHEMA = ItemEncryptionSchema
    .builder()
    .partitionKeyName("pk")
    .encryptAndSign("secret")
    .build();
  private static final Map<String, AttributeValue> ITEM = Map.of(
    "pk", AttributeValue.fromS("key"),
    "secret", AttributeValue.fromS("hidden")
  );

  private static Keyring keyring() {
    return RawAesKeyring
      .builder()
      .keyNamespace("ns")
      .keyName("name")
      .wrappingKey(new byte[32])
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
  }

  private static DynamoDbTableEncryptionConfig config(String tableName) {
    return DynamoDbTableEncryptionConfig
      .builder()
      .tableName(tableName)
      .schema(SCHEMA)
      .keyring(keyring())
      .build();
  }

  private static ExecutionAttributes attributes(String service, ClientType type, String operation) {
    ExecutionAttributes attributes = new ExecutionAttributes();
    attributes.putAttribute(SdkExecutionAttribute.SERVICE_NAME, service);
    attributes.putAttribute(SdkExecutionAttribute.CLIENT_TYPE, type);
    attributes.putAttribute(SdkExecutionAttribute.OPERATION_NAME, operation);
    return attributes;
  }

  private static SdkRequest modifyRequest(
    DynamoDbEncryptionInterceptor interceptor,
    SdkRequest request,
    ExecutionAttributes attributes
  ) {
    return interceptor.modifyRequest(
      InterceptorContext.builder().request(request).build(),
      attributes
    );
  }

  // A PutItem for a configured table leaves with its item encrypted under the table name, which
  // is also the default logical table name: only an item encryptor bound to "orders" can read it.
  @Test
  void putItemIsEncryptedUnderTheTableName() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    PutItemRequest sent = (PutItemRequest) modifyRequest(
      interceptor,
      PutItemRequest.builder().tableName(TABLE).item(ITEM).build(),
      attributes("DynamoDb", ClientType.SYNC, "PutItem")
    );
    assertNotNull(sent.item().get("aws_dbe_head"));
    assertNotNull(sent.item().get("secret").b());

    DynamoDbItemEncryptor sameName = itemEncryptor(TABLE);
    DynamoDbItemEncryptor otherName = itemEncryptor("other");
    assertEquals(ITEM, sameName.decryptItem(sent.item()).plaintextItem());
    // The logical table name is in the encryption context the raw AES keyring binds into each
    // EDK, so with the wrong name the data key fails to decrypt, before the footer is checked.
    assertThrowsExactly(
      VerificationFailedException.class,
      () -> otherName.decryptItem(sent.item())
    );
  }

  // A signed compound beacon is written as a plaintext attribute of its own name and signed, so the
  // item encryptor itemEncryptor(table) hands out has an action for it, as the transforms' does.
  @Test
  void itemEncryptorSignsTheTablesSignedBeacons() {
    SignedPart part = SignedPart.builder().name("signed").prefix("S-").build();
    BeaconConfig beacons = BeaconConfig
      .builder()
      .standardBeacons(StandardBeacon.builder().name("secret").bitLength(8).build())
      .compoundBeacons(CompoundBeacon.builder().name("signedBeacon").separator('.').signed(part).build())
      .keyStore(TestKeyStore.returning(new byte[32]))
      .keySource(BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(java.time.Duration.ofSeconds(60)).build())
      .build();
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(
        DynamoDbTableEncryptionConfig
          .builder()
          .tableName(TABLE)
          .schema(ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").signOnly("signed").build())
          .keyring(keyring())
          .beaconConfig(beacons)
          .build()
      )
      .build();
    Map<String, AttributeValue> item = Map.of(
      "pk", AttributeValue.fromS("key"),
      "signed", AttributeValue.fromS("x"),
      "signedBeacon", AttributeValue.fromS("S-x")
    );

    DynamoDbItemEncryptor encryptor = interceptor.itemEncryptor(TABLE);

    assertEquals(item, encryptor.decryptItem(encryptor.encryptItem(item).encryptedItem()).plaintextItem());
  }

  // itemEncryptor(table) is built from that table's configuration: it reads the interceptor's
  // item, another table's encryptor (another logical name) can't, and an unconfigured table has
  // none.
  @Test
  void itemEncryptorUsesTheTablesConfiguration() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE), config("archive"))
      .build();
    PutItemRequest sent = (PutItemRequest) modifyRequest(
      interceptor,
      PutItemRequest.builder().tableName(TABLE).item(ITEM).build(),
      attributes("DynamoDb", ClientType.SYNC, "PutItem")
    );

    DynamoDbItemEncryptor orders = interceptor.itemEncryptor(TABLE);
    assertSame(orders, interceptor.itemEncryptor(TABLE));
    assertEquals(ITEM, orders.decryptItem(sent.item()).plaintextItem());
    assertThrowsExactly(
      VerificationFailedException.class,
      () -> interceptor.itemEncryptor("archive").decryptItem(sent.item())
    );
    assertThrowsExactly(ValidationException.class, () -> interceptor.itemEncryptor("other"));
    assertThrowsExactly(NullPointerException.class, () -> interceptor.itemEncryptor(null));
  }

  private static DynamoDbItemEncryptor itemEncryptor(String logicalTableName) {
    return DynamoDbItemEncryptor
      .builder()
      .logicalTableName(logicalTableName)
      .schema(SCHEMA)
      .keyring(keyring())
      .build();
  }

  // The transforms return toBuilder() copies of the request, so the caller's override
  // configuration survives without the interceptor copying it, as in the Dafny-era interceptor.
  @Test
  void putItemKeepsTheOverrideConfiguration() {
    AwsRequestOverrideConfiguration override = AwsRequestOverrideConfiguration
      .builder()
      .putHeader("x-test", "kept")
      .build();
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    PutItemRequest sent = (PutItemRequest) modifyRequest(
      interceptor,
      PutItemRequest.builder().tableName(TABLE).item(ITEM).overrideConfiguration(override).build(),
      attributes("DynamoDb", ClientType.SYNC, "PutItem")
    );
    assertNotNull(sent.item().get("aws_dbe_head"));
    assertEquals(override, sent.overrideConfiguration().orElseThrow());
  }

  // A GetItem response is decrypted, and keeps the original response metadata and HTTP response.
  @Test
  void getItemResponseIsDecryptedWithItsMetadata() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    Map<String, AttributeValue> stored = itemEncryptor(TABLE).encryptItem(ITEM).encryptedItem();
    GetItemRequest request = GetItemRequest
      .builder()
      .tableName(TABLE)
      .key(Map.of("pk", AttributeValue.fromS("key")))
      .build();
    ExecutionAttributes attributes = attributes("DynamoDb", ClientType.SYNC, "GetItem");
    modifyRequest(interceptor, request, attributes);
    SdkHttpResponse http = SdkHttpResponse.builder().statusCode(200).build();
    GetItemResponse response = (GetItemResponse) GetItemResponse
      .builder()
      .item(stored)
      .responseMetadata(
        DynamoDbResponseMetadata.create(
          software.amazon.awssdk.awscore.DefaultAwsResponseMetadata.create(
            Map.of(AwsHeader.AWS_REQUEST_ID, "request-1")
          )
        )
      )
      .sdkHttpResponse(http)
      .build();

    GetItemResponse received = (GetItemResponse) interceptor.modifyResponse(
      InterceptorContext.builder().request(request).response(response).build(),
      attributes
    );
    assertEquals(ITEM, received.item());
    assertEquals("request-1", received.responseMetadata().requestId());
    assertSame(http, received.sdkHttpResponse());
  }

  // A request for a table without a configuration passes through unchanged.
  @Test
  void unconfiguredTablePassesThrough() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    PutItemRequest request = PutItemRequest.builder().tableName("plain").item(ITEM).build();
    assertSame(
      request,
      modifyRequest(interceptor, request, attributes("DynamoDb", ClientType.SYNC, "PutItem"))
    );
  }

  // The interceptor fails closed: another service, the async client, and an operation it doesn't
  // know are each rejected (Dafny-era DynamoDbEncryptionInterceptor.modifyRequest).
  @Test
  void rejectsWhatItCannotProtect() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    PutItemRequest request = PutItemRequest.builder().tableName(TABLE).item(ITEM).build();
    DynamoDbEncryptionTransformsException otherService = assertThrowsExactly(
      DynamoDbEncryptionTransformsException.class,
      () -> modifyRequest(interceptor, request, attributes("S3", ClientType.SYNC, "PutItem"))
    );
    DynamoDbEncryptionTransformsException async = assertThrowsExactly(
      DynamoDbEncryptionTransformsException.class,
      () -> modifyRequest(interceptor, request, attributes("DynamoDb", ClientType.ASYNC, "PutItem"))
    );
    DynamoDbEncryptionTransformsException unknown = assertThrowsExactly(
      DynamoDbEncryptionTransformsException.class,
      () -> modifyRequest(interceptor, request, attributes("DynamoDb", ClientType.SYNC, "NewOp"))
    );
    assertEquals(
      "DynamoDbEncryptionInterceptor does not support use with services other than DynamoDb.",
      otherService.getMessage()
    );
    assertEquals(
      "DynamoDbEncryptionInterceptor does not support use with the Async client.",
      async.getMessage()
    );
    assertEquals(
      "DynamoDbEncryptionInterceptor does not support use with unrecognized operation: NewOp",
      unknown.getMessage()
    );
  }

  // Two physical tables can't share a logical table name (transforms Index.dfy).
  @Test
  void duplicateLogicalTableNameIsRejected() {
    DynamoDbTableEncryptionConfig second = DynamoDbTableEncryptionConfig
      .builder()
      .tableName("orders-restored")
      .logicalTableName(TABLE)
      .schema(SCHEMA)
      .keyring(keyring())
      .build();
    DynamoDbEncryptionInterceptor.Builder builder = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE), second);
    InvalidConfigurationException error = assertThrowsExactly(
      InvalidConfigurationException.class,
      builder::build
    );
    assertEquals(
      "Duplicate logical table mapped to multiple physical tables: orders",
      error.getMessage()
    );
  }

  // Two configurations for one physical table: without the check, the second would silently
  // replace the first.
  @Test
  void duplicatePhysicalTableIsRejected() {
    DynamoDbTableEncryptionConfig sameTable = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(TABLE)
      .logicalTableName("other-logical")
      .schema(SCHEMA)
      .keyring(keyring())
      .build();
    DynamoDbEncryptionInterceptor.Builder builder = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE), sameTable);
    InvalidConfigurationException error = assertThrowsExactly(
      InvalidConfigurationException.class,
      builder::build
    );
    assertEquals("Duplicate configuration for table orders", error.getMessage());
  }

  // Dafny maps the item encryptor's build failure into its own error; here a table without a
  // keyring or CMM fails with that failure as the cause.
  @Test
  void itemEncryptorFailuresAreWrapped() {
    DynamoDbTableEncryptionConfig noMaterials = DynamoDbTableEncryptionConfig
      .builder()
      .tableName(TABLE)
      .schema(SCHEMA)
      .build();
    DynamoDbEncryptionInterceptor.Builder builder = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(noMaterials);
    InvalidConfigurationException error = assertThrowsExactly(
      InvalidConfigurationException.class,
      builder::build
    );
    assertInstanceOf(DynamoDbItemEncryptorException.class, error.getCause());
  }

  // Forgetting tableConfigs would otherwise give an interceptor that encrypts nothing.
  @Test
  void anInterceptorNeedsItsTableConfigs() {
    InvalidConfigurationException error = assertThrowsExactly(
      InvalidConfigurationException.class,
      () -> DynamoDbEncryptionInterceptor.builder().build()
    );
    assertEquals("Missing value for required field `tableConfigs`", error.getMessage());
    // An explicitly empty list is allowed, and encrypts nothing.
    PutItemRequest request = PutItemRequest.builder().tableName(TABLE).item(ITEM).build();
    assertSame(
      request,
      modifyRequest(
        DynamoDbEncryptionInterceptor.builder().tableConfigs(List.of()).build(),
        request,
        attributes("DynamoDb", ClientType.SYNC, "PutItem")
      )
    );
  }

  // A request without an operation name is an unrecognized operation, not a NullPointerException.
  @Test
  void aMissingOperationNameIsRejected() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    PutItemRequest request = PutItemRequest.builder().tableName(TABLE).item(ITEM).build();
    DynamoDbEncryptionTransformsException error = assertThrowsExactly(
      DynamoDbEncryptionTransformsException.class,
      () -> modifyRequest(interceptor, request, attributes("DynamoDb", ClientType.SYNC, null))
    );
    assertEquals(
      "DynamoDbEncryptionInterceptor does not support use with unrecognized operation: null",
      error.getMessage()
    );
  }

  // A supported operation that carries no items passes through both hooks unchanged.
  @Test
  void describeTablePassesThrough() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    ExecutionAttributes attributes = attributes("DynamoDb", ClientType.SYNC, "DescribeTable");
    DescribeTableRequest request = DescribeTableRequest.builder().tableName(TABLE).build();
    assertSame(request, modifyRequest(interceptor, request, attributes));
    DescribeTableResponse response = DescribeTableResponse.builder().build();
    assertSame(
      response,
      interceptor.modifyResponse(
        InterceptorContext.builder().request(request).response(response).build(),
        attributes
      )
    );
  }

  @Test
  void batchWriteItemsAreEncrypted() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    BatchWriteItemRequest request = BatchWriteItemRequest
      .builder()
      .requestItems(
        Map.of(
          TABLE,
          List.of(WriteRequest.builder().putRequest(PutRequest.builder().item(ITEM).build()).build())
        )
      )
      .build();
    BatchWriteItemRequest sent = (BatchWriteItemRequest) modifyRequest(
      interceptor,
      request,
      attributes("DynamoDb", ClientType.SYNC, "BatchWriteItem")
    );
    Map<String, AttributeValue> written = sent.requestItems().get(TABLE).get(0).putRequest().item();
    assertNotNull(written.get("aws_dbe_head"));
    assertEquals(ITEM, itemEncryptor(TABLE).decryptItem(written).plaintextItem());
  }

  @Test
  void queryAndScanResponsesAreDecrypted() {
    DynamoDbEncryptionInterceptor interceptor = DynamoDbEncryptionInterceptor
      .builder()
      .tableConfigs(config(TABLE))
      .build();
    Map<String, AttributeValue> stored = itemEncryptor(TABLE).encryptItem(ITEM).encryptedItem();

    ExecutionAttributes queryAttributes = attributes("DynamoDb", ClientType.SYNC, "Query");
    QueryRequest query = QueryRequest
      .builder()
      .tableName(TABLE)
      .keyConditionExpression("pk = :pk")
      .expressionAttributeValues(Map.of(":pk", AttributeValue.fromS("key")))
      .build();
    modifyRequest(interceptor, query, queryAttributes);
    QueryResponse queried = (QueryResponse) interceptor.modifyResponse(
      InterceptorContext
        .builder()
        .request(query)
        .response(QueryResponse.builder().items(List.of(stored)).count(1).build())
        .build(),
      queryAttributes
    );
    assertEquals(List.of(ITEM), queried.items());

    ExecutionAttributes scanAttributes = attributes("DynamoDb", ClientType.SYNC, "Scan");
    ScanRequest scan = ScanRequest.builder().tableName(TABLE).build();
    modifyRequest(interceptor, scan, scanAttributes);
    ScanResponse scanned = (ScanResponse) interceptor.modifyResponse(
      InterceptorContext
        .builder()
        .request(scan)
        .response(ScanResponse.builder().items(List.of(stored)).count(1).build())
        .build(),
      scanAttributes
    );
    assertEquals(List.of(ITEM), scanned.items());
  }
}
