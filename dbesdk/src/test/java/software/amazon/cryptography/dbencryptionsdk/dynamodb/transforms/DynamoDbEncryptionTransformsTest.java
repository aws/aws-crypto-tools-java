// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchGetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.BatchWriteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ConditionCheck;
import software.amazon.awssdk.services.dynamodb.model.Delete;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemRequest;
import software.amazon.awssdk.services.dynamodb.model.DeleteItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ExecuteStatementRequest;
import software.amazon.awssdk.services.dynamodb.model.Get;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.ItemResponse;
import software.amazon.awssdk.services.dynamodb.model.KeysAndAttributes;
import software.amazon.awssdk.services.dynamodb.model.Put;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.awssdk.services.dynamodb.model.ReturnValue;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItem;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactGetItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItem;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsRequest;
import software.amazon.awssdk.services.dynamodb.model.TransactWriteItemsResponse;
import software.amazon.awssdk.services.dynamodb.model.Update;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemRequest;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemResponse;
import software.amazon.awssdk.services.dynamodb.model.WriteRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestStrings;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.LiteralBeaconKeyProvider;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.structuredencryption.CryptoAction;

class DynamoDbEncryptionTransformsTest {

  private static final String TABLE = "encrypted_table";
  private static final String MARKER = "ENCRYPTED";

  // Reversible fake: encrypt stamps a marker attribute, decrypt removes it, so a
  // test can tell whether the middleware ran encrypt/decrypt without any MPL.
  private static class MarkerCryptor implements ItemCryptor {

    @Override
    public Result encryptItem(Map<String, AttributeValue> item) {
      Map<String, AttributeValue> out = new LinkedHashMap<>(item);
      out.put(MARKER, AttributeValue.fromS("1"));
      return new Result(out, Optional.empty());
    }

    @Override
    public Result decryptItem(Map<String, AttributeValue> item) {
      Map<String, AttributeValue> out = new LinkedHashMap<>(item);
      out.remove(MARKER);
      return new Result(out, Optional.empty());
    }
  }

  private static DynamoDbEncryptionTransforms client(PlaintextOverride override) {
    return clientWithActions(override, Collections.emptyMap());
  }

  private static DynamoDbEncryptionTransforms clientWithActions(
      PlaintextOverride override, Map<String, CryptoAction> actions) {
    TableConfig table =
        TableConfig.builder()
            .logicalTableName(TABLE)
            .partitionKeyName("pk")
            .plaintextOverride(override)
            .attributeActionsOnEncrypt(actions)
            .itemCryptor(new MarkerCryptor())
            .build();
    return new DynamoDbEncryptionTransforms(
        Collections.singletonMap(TABLE, table), Collections.emptyMap());
  }

  private static DynamoDbEncryptionTransforms client() {
    return client(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ);
  }

  @Test
  void putInputPassesThroughUnconfiguredTable() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName("other_table")
            .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
            .build();
    assertSame(input, client().putItemInputTransform(input));
  }

  @Test
  void putInputEncryptsItem() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
            .build();
    PutItemRequest out = client().putItemInputTransform(input);
    assertTrue(out.item().containsKey(MARKER));
  }

  @Test
  void putInputForcePlaintextWriteSkipsEncryption() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
            .build();
    PutItemRequest out =
        client(PlaintextOverride.FORCE_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
            .putItemInputTransform(input);
    assertFalse(out.item().containsKey(MARKER));
  }

  @Test
  void putInputRejectsReservedAttributeName() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(Collections.singletonMap("aws_dbe_x", AttributeValue.fromS("x")))
            .build();
    assertThrows(InvalidItemException.class, () -> client().putItemInputTransform(input));
  }

  @Test
  void putInputRejectsConditionOnEncryptedAttribute() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
            .conditionExpression("secret = :v")
            .build();
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("secret", CryptoAction.ENCRYPT_AND_SIGN));
    assertThrows(UnsupportedRequestException.class, () -> client.putItemInputTransform(input));
  }

  // PutItemTransform.dfy 56-57 and TransactWriteItemsTransform.dfy 83-87: the reserved-name check
  // runs before the condition expression check, so when both fail the reserved name is reported.
  @Test
  void aWriteReportsAReservedNameBeforeItsConditionExpression() {
    Map<String, AttributeValue> reserved =
        Collections.singletonMap("aws_dbe_x", AttributeValue.fromS("x"));
    String readsSecret = "secret = :v";
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("secret", CryptoAction.ENCRYPT_AND_SIGN));
    PutItemRequest put =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(reserved)
            .conditionExpression(readsSecret)
            .build();
    TransactWriteItemsRequest transact =
        TransactWriteItemsRequest.builder()
            .transactItems(
                TransactWriteItem.builder()
                    .put(
                        Put.builder()
                            .tableName(TABLE)
                            .item(reserved)
                            .conditionExpression(readsSecret)
                            .build())
                    .build())
            .build();
    String expected =
        "Attribute name aws_dbe_x not allowed; names starting with \"aws_dbe_\" are reserved.";

    assertEquals(
        expected,
        assertThrowsExactly(InvalidItemException.class, () -> client.putItemInputTransform(put))
            .getMessage());
    assertEquals(
        expected,
        assertThrowsExactly(
                InvalidItemException.class, () -> client.transactWriteItemsInputTransform(transact))
            .getMessage());
  }

  // DDBSupport.dfy QueryInputForBeacons and ScanInputForBeacons: with no beacons, an expression
  // that
  // reads an ENCRYPT_AND_SIGN attribute is refused (FilterExpr.dfy TestBeaconize).
  @Test
  void aQueryOrScanWithNoBeaconsRefusesAnEncryptedAttribute() {
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            TestMaps.mapOf(
                "secret",
                CryptoAction.ENCRYPT_AND_SIGN,
                "other",
                CryptoAction.ENCRYPT_AND_SIGN,
                "signed",
                CryptoAction.SIGN_ONLY));
    QueryRequest byKey =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("pk = :p AND secret = :v")
            .build();
    // The key condition is checked before the filter, whatever the names' alphabetical order.
    QueryRequest keyThenFilter =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("secret = :v")
            .filterExpression("other = :v")
            .build();
    QueryRequest byName =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("pk = :p")
            .filterExpression("#s = :v")
            .expressionAttributeNames(Collections.singletonMap("#s", "secret"))
            .build();
    ScanRequest scan =
        ScanRequest.builder().tableName(TABLE).filterExpression("begins_with(secret, :v)").build();
    // The first encrypted attribute in the expression is named, not the alphabetically first.
    ScanRequest secretFirst =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("secret = :v AND other = :v")
            .build();

    String refused = "Field secret is encrypted, and cannot be searched without a beacon.";
    assertEquals(refused, refusal(() -> client.queryInputTransform(byKey)));
    assertEquals(refused, refusal(() -> client.queryInputTransform(keyThenFilter)));
    assertEquals(refused, refusal(() -> client.queryInputTransform(byName)));
    assertEquals(refused, refusal(() -> client.scanInputTransform(scan)));
    assertEquals(refused, refusal(() -> client.scanInputTransform(secretFirst)));
  }

  // The names that TestBeaconize does not resolve to an encrypted attribute pass unchanged: a
  // signed or unlisted attribute, a document path (one token, not an attribute name), and a
  // placeholder missing from ExpressionAttributeNames.
  @Test
  void aQueryOrScanWithNoBeaconsPassesWhatItCannotNameAsEncrypted() {
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            TestMaps.mapOf(
                "secret", CryptoAction.ENCRYPT_AND_SIGN, "signed", CryptoAction.SIGN_ONLY));
    QueryRequest signed =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("pk = :p AND signed = :v")
            .build();
    QueryRequest path =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("pk = :p")
            .filterExpression("secret.a = :v")
            .build();
    ScanRequest unnamed =
        ScanRequest.builder().tableName(TABLE).filterExpression("#s = :v").build();

    assertSame(signed, client.queryInputTransform(signed));
    assertSame(path, client.queryInputTransform(path));
    assertSame(unnamed, client.scanInputTransform(unnamed));
  }

  // DDBSupport.dfy: ValidateExpressionLength runs before TestBeaconize, and a Scan resolves names
  // the same way a Query does.
  @Test
  void aNoBeaconQueryOrScanChecksLengthFirstAndResolvesNamesInAScan() {
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("secret", CryptoAction.ENCRYPT_AND_SIGN));
    String longReadOfSecret = "secret = :v" + TestStrings.repeat(" ", 4096);
    ScanRequest overLimit =
        ScanRequest.builder().tableName(TABLE).filterExpression(longReadOfSecret).build();
    ScanRequest byName =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("#s = :v")
            .expressionAttributeNames(Collections.singletonMap("#s", "secret"))
            .build();

    assertEquals(
        "FilterExpression exceeds maximum length of 4096 characters.",
        refusal(() -> client.scanInputTransform(overLimit)));
    assertEquals(
        "Field secret is encrypted, and cannot be searched without a beacon.",
        refusal(() -> client.scanInputTransform(byName)));
  }

  // BatchWriteItemTransform.dfy 55: each put request's item is checked for reserved names.
  @Test
  void batchWriteRejectsAReservedAttributeName() {
    BatchWriteItemRequest input =
        BatchWriteItemRequest.builder()
            .requestItems(
                Collections.singletonMap(
                    TABLE,
                    Collections.singletonList(
                        WriteRequest.builder()
                            .putRequest(
                                PutRequest.builder()
                                    .item(
                                        Collections.singletonMap(
                                            "aws_dbe_x", AttributeValue.fromS("x")))
                                    .build())
                            .build())))
            .build();

    assertEquals(
        "Attribute name aws_dbe_x not allowed; names starting with \"aws_dbe_\" are reserved.",
        assertThrowsExactly(
                InvalidItemException.class, () -> client().batchWriteItemInputTransform(input))
            .getMessage());
  }

  private static String refusal(Executable transform) {
    return assertThrowsExactly(UnsupportedRequestException.class, transform).getMessage();
  }

  @Test
  void putInputAllowsConditionOnPlaintextAttribute() {
    PutItemRequest input =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
            .conditionExpression("attribute_not_exists(pk)")
            .build();
    PutItemRequest out =
        clientWithActions(
                PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
                Collections.singletonMap("secret", CryptoAction.ENCRYPT_AND_SIGN))
            .putItemInputTransform(input);
    assertTrue(out.item().containsKey(MARKER));
  }

  @Test
  void getOutputDecryptsItem() {
    GetItemRequest original = GetItemRequest.builder().tableName(TABLE).build();
    GetItemResponse response =
        GetItemResponse.builder()
            .item(TestMaps.mapOf("a", AttributeValue.fromS("x"), MARKER, AttributeValue.fromS("1")))
            .build();
    GetItemResponse out = client().getItemOutputTransform(original, response);
    assertFalse(out.item().containsKey(MARKER));
  }

  @Test
  void getOutputPassesThroughWhenNoItem() {
    GetItemRequest original = GetItemRequest.builder().tableName(TABLE).build();
    GetItemResponse response = GetItemResponse.builder().build();
    assertSame(response, client().getItemOutputTransform(original, response));
  }

  @Test
  void batchGetOutputDecryptsConfiguredTableOnly() {
    BatchGetItemRequest original = BatchGetItemRequest.builder().build();
    BatchGetItemResponse response =
        BatchGetItemResponse.builder()
            .responses(
                TestMaps.mapOf(
                    TABLE,
                    Collections.singletonList(
                        TestMaps.mapOf(
                            "a", AttributeValue.fromS("x"), MARKER, AttributeValue.fromS("1"))),
                    "plain_table",
                    Collections.singletonList(
                        Collections.singletonMap("b", AttributeValue.fromS("y")))))
            .build();
    BatchGetItemResponse out = client().batchGetItemOutputTransform(original, response);
    assertFalse(out.responses().get(TABLE).get(0).containsKey(MARKER));
  }

  // An item that fails to decrypt: the cryptor rejects any item with a "bad" attribute.
  private static final VerificationFailedException ATTEMPT =
      VerificationFailedException.builder()
          .message("attempt")
          .service(Service.KMS)
          .resource(KmsKeyResource.of("attempt key"))
          .build();
  private static final VerificationFailedException TAMPERED =
      VerificationFailedException.builder()
          .message("Signature of record does not match")
          .service(Service.KMS)
          .resource(KmsKeyResource.of("key"))
          .retryKind(RetryKind.TRANSIENT)
          .build();
  // A failure made of attempts reads its service and resource from them.
  private static final VerificationFailedException TAMPERED_ATTEMPTS =
      VerificationFailedException.builder()
          .message("Signature of record does not match")
          .failures(Collections.singletonList(ATTEMPT))
          .build();

  private static DynamoDbEncryptionTransforms rejectingBadItems() {
    return rejecting(TAMPERED, null);
  }

  // The cryptor throws failure for any item with a "bad" attribute.
  private static DynamoDbEncryptionTransforms rejecting(
      RuntimeException failure, SearchInfo search) {
    TableConfig.Builder table =
        TableConfig.builder()
            .logicalTableName(TABLE)
            .partitionKeyName("pk")
            .plaintextOverride(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .attributeActionsOnEncrypt(Collections.emptyMap())
            .itemCryptor(
                new MarkerCryptor() {
                  @Override
                  public Result decryptItem(Map<String, AttributeValue> item) {
                    if (item.containsKey("bad")) {
                      throw failure;
                    }
                    return super.decryptItem(item);
                  }
                });
    if (search != null) {
      table.search(search);
    }
    return new DynamoDbEncryptionTransforms(
        Collections.singletonMap(TABLE, table.build()), Collections.emptyMap());
  }

  private static void assertNamesPosition(String expectedPrefix, Executable read) {
    assertNamesPosition(TAMPERED, expectedPrefix, read);
  }

  private static void assertNamesPosition(
      VerificationFailedException expected, String expectedPrefix, Executable read) {
    VerificationFailedException thrown =
        assertThrowsExactly(VerificationFailedException.class, read);
    assertEquals(expectedPrefix + expected.getMessage(), thrown.getMessage());
    assertSame(expected, thrown.getCause());
    assertEquals(expected.service(), thrown.service());
    assertEquals(expected.resource(), thrown.resource());
    assertEquals(expected.retryKind(), thrown.retryKind());
    assertEquals(expected.failures(), thrown.failures());
  }

  // A read of several items names the one that failed by its position in the response, never by
  // its key values; the exception keeps the item's kind and details, with the item's exception as
  // the cause. The item before it decrypts, so the position is the failing item's.
  @Test
  void aFailedItemInAMultiItemReadIsNamedByPosition() {
    DynamoDbEncryptionTransforms transforms = rejectingBadItems();
    List<Map<String, AttributeValue>> items =
        Arrays.asList(
            Collections.singletonMap("pk", AttributeValue.fromS("1")),
            TestMaps.mapOf("pk", AttributeValue.fromS("2"), "bad", AttributeValue.fromS("x")));
    assertNamesPosition(
        "Failed to decrypt item at index 1 of the Query response: ",
        () ->
            transforms.queryOutputTransform(
                QueryRequest.builder().tableName(TABLE).build(),
                QueryResponse.builder().items(items).build()));
    assertNamesPosition(
        "Failed to decrypt item at index 1 of the Scan response: ",
        () ->
            transforms.scanOutputTransform(
                ScanRequest.builder().tableName(TABLE).build(),
                ScanResponse.builder().items(items).build()));
    assertNamesPosition(
        "Failed to decrypt item at index 1 for table " + TABLE + " of the BatchGetItem response: ",
        () ->
            transforms.batchGetItemOutputTransform(
                BatchGetItemRequest.builder().build(),
                BatchGetItemResponse.builder()
                    .responses(Collections.singletonMap(TABLE, items))
                    .build()));
    TransactGetItem get =
        TransactGetItem.builder()
            .get(
                Get.builder()
                    .tableName(TABLE)
                    .key(Collections.singletonMap("pk", AttributeValue.fromS("1")))
                    .build())
            .build();
    assertNamesPosition(
        "Failed to decrypt item at index 1 of the TransactGetItems response: ",
        () ->
            transforms.transactGetItemsOutputTransform(
                TransactGetItemsRequest.builder().transactItems(get, get).build(),
                TransactGetItemsResponse.builder()
                    .responses(
                        ItemResponse.builder().item(items.get(0)).build(),
                        ItemResponse.builder().item(items.get(1)).build())
                    .build()));
  }

  // On a table with beacons, Query and Scan decrypt every item before filtering, and name a failed
  // one the same way.
  @Test
  void aFailedItemOnTheBeaconPathIsNamedByPosition() {
    StandardBeaconHasher beacon = StandardBeaconHasher.create("std4", 16, "std4", false, 0);
    SearchInfo search =
        new SearchInfo(
            BeaconVersion.of(Collections.singletonList(beacon)),
            new LiteralBeaconKeyProvider(Collections.singletonMap("std4", new byte[64])),
            Optional.empty(),
            new WritePartitions(1, null, "t", "t"));
    DynamoDbEncryptionTransforms transforms = rejecting(TAMPERED_ATTEMPTS, search);
    List<Map<String, AttributeValue>> items =
        Arrays.asList(
            Collections.singletonMap("pk", AttributeValue.fromS("1")),
            TestMaps.mapOf("pk", AttributeValue.fromS("2"), "bad", AttributeValue.fromS("x")));
    assertNamesPosition(
        TAMPERED_ATTEMPTS,
        "Failed to decrypt item at index 1 of the Query response: ",
        () ->
            transforms.queryOutputTransform(
                QueryRequest.builder().tableName(TABLE).build(),
                QueryResponse.builder().items(items).build()));
    assertNamesPosition(
        TAMPERED_ATTEMPTS,
        "Failed to decrypt item at index 1 of the Scan response: ",
        () ->
            transforms.scanOutputTransform(
                ScanRequest.builder().tableName(TABLE).build(),
                ScanResponse.builder().items(items).build()));
  }

  // A CustomComponentException's cause is the caller's own exception, also when a position is
  // added to it.
  @Test
  void aCallersExceptionStaysTheCauseWhenThePositionIsAdded() {
    IllegalStateException callers = new IllegalStateException("caller's keyring failed");
    CustomComponentException failure =
        CustomComponentException.builder().message(callers.getMessage()).cause(callers).build();
    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () ->
                rejecting(failure, null)
                    .queryOutputTransform(
                        QueryRequest.builder().tableName(TABLE).build(),
                        QueryResponse.builder()
                            .items(
                                Collections.singletonList(
                                    TestMaps.mapOf(
                                        "pk",
                                        AttributeValue.fromS("2"),
                                        "bad",
                                        AttributeValue.fromS("x"))))
                            .build()));
    assertEquals(
        "Failed to decrypt item at index 0 of the Query response: caller's keyring failed",
        thrown.getMessage());
    assertSame(callers, thrown.getCause());
  }

  // A read of one item has no position to name: its exception reaches the caller as it is.
  @Test
  void aFailedSingleItemReadThrowsTheItemsException() {
    assertSame(
        TAMPERED,
        assertThrowsExactly(
            VerificationFailedException.class,
            () ->
                rejectingBadItems()
                    .getItemOutputTransform(
                        GetItemRequest.builder().tableName(TABLE).build(),
                        GetItemResponse.builder()
                            .item(
                                TestMaps.mapOf(
                                    "pk",
                                    AttributeValue.fromS("2"),
                                    "bad",
                                    AttributeValue.fromS("x")))
                            .build())));
  }

  @Test
  void transactGetOutputRejectsCountMismatch() {
    TransactGetItemsRequest original =
        TransactGetItemsRequest.builder()
            .transactItems(
                TransactGetItem.builder()
                    .get(
                        Get.builder()
                            .tableName(TABLE)
                            .key(Collections.singletonMap("pk", AttributeValue.fromS("1")))
                            .build())
                    .build())
            .build();
    TransactGetItemsResponse response =
        TransactGetItemsResponse.builder()
            .responses(ItemResponse.builder().build(), ItemResponse.builder().build())
            .build();
    assertThrows(
        ServiceException.class, () -> client().transactGetItemsOutputTransform(original, response));
  }

  @Test
  void updateInputRejectsSignedAttributeInExpression() {
    UpdateItemRequest input =
        UpdateItemRequest.builder()
            .tableName(TABLE)
            .updateExpression("SET signedAttr = :v")
            .build();
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("signedAttr", CryptoAction.SIGN_ONLY));
    assertThrows(UnsupportedRequestException.class, () -> client.updateItemInputTransform(input));
  }

  @Test
  void updateOutputUpdatedNewRejectsSignedAttribute() {
    UpdateItemRequest original =
        UpdateItemRequest.builder().tableName(TABLE).returnValues(ReturnValue.UPDATED_NEW).build();
    UpdateItemResponse response =
        UpdateItemResponse.builder()
            .attributes(Collections.singletonMap("signedAttr", AttributeValue.fromS("x")))
            .build();
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("signedAttr", CryptoAction.SIGN_ONLY));
    assertThrows(
        UnsupportedRequestException.class,
        () -> client.updateItemOutputTransform(original, response));
  }

  @Test
  void updateOutputAllOldDecrypts() {
    UpdateItemRequest original =
        UpdateItemRequest.builder().tableName(TABLE).returnValues(ReturnValue.ALL_OLD).build();
    UpdateItemResponse response =
        UpdateItemResponse.builder()
            .attributes(
                TestMaps.mapOf("a", AttributeValue.fromS("x"), MARKER, AttributeValue.fromS("1")))
            .build();
    UpdateItemResponse out = client().updateItemOutputTransform(original, response);
    assertFalse(out.attributes().containsKey(MARKER));
  }

  @Test
  void batchWriteInputEncryptsPutRequests() {
    WriteRequest put =
        WriteRequest.builder()
            .putRequest(
                PutRequest.builder()
                    .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
                    .build())
            .build();
    BatchWriteItemRequest input =
        BatchWriteItemRequest.builder()
            .requestItems(Collections.singletonMap(TABLE, Collections.singletonList(put)))
            .build();
    BatchWriteItemRequest out = client().batchWriteItemInputTransform(input);
    assertTrue(out.requestItems().get(TABLE).get(0).putRequest().item().containsKey(MARKER));
  }

  @Test
  void transactWriteInputRejectsItemWithNoOperation() {
    TransactWriteItemsRequest input =
        TransactWriteItemsRequest.builder()
            .transactItems(TransactWriteItem.builder().build())
            .build();
    assertThrows(
        UnsupportedRequestException.class, () -> client().transactWriteItemsInputTransform(input));
  }

  @Test
  void transactWriteInputEncryptsPut() {
    TransactWriteItem item =
        TransactWriteItem.builder()
            .put(
                Put.builder()
                    .tableName(TABLE)
                    .item(Collections.singletonMap("a", AttributeValue.fromS("x")))
                    .build())
            .build();
    TransactWriteItemsRequest input =
        TransactWriteItemsRequest.builder().transactItems(item).build();
    TransactWriteItemsRequest out = client().transactWriteItemsInputTransform(input);
    assertTrue(out.transactItems().get(0).put().item().containsKey(MARKER));
  }

  @Test
  void queryOutputDecryptsItems() {
    QueryRequest original = QueryRequest.builder().tableName(TABLE).build();
    QueryResponse response =
        QueryResponse.builder()
            .items(
                Collections.singletonList(
                    TestMaps.mapOf(
                        "a", AttributeValue.fromS("x"), MARKER, AttributeValue.fromS("1"))))
            .build();
    QueryResponse out = client().queryOutputTransform(original, response);
    assertFalse(out.items().get(0).containsKey(MARKER));
  }

  @Test
  void queryInputRejectsLegacyAttributesToGet() {
    QueryRequest input = QueryRequest.builder().tableName(TABLE).attributesToGet("a").build();
    assertThrows(UnsupportedRequestException.class, () -> client().queryInputTransform(input));
  }

  @Test
  void partiqlRejectsEncryptedTable() {
    ExecuteStatementRequest input =
        ExecuteStatementRequest.builder().statement("SELECT * FROM " + TABLE).build();
    assertThrows(
        UnsupportedRequestException.class, () -> client().executeStatementInputTransform(input));
  }

  @Test
  void partiqlPassesThroughUnconfiguredTable() {
    ExecuteStatementRequest input =
        ExecuteStatementRequest.builder().statement("SELECT * FROM other_table").build();
    assertSame(input, client().executeStatementInputTransform(input));
  }

  @Test
  void conditionExtractorSkipsAttributeExistsOperand() {
    List<String> attributes =
        ConditionExpressionParser.extractAttributes(
            "attribute_exists(#a) AND #b = :v", TestMaps.mapOf("#a", "aa", "#b", "bb"));
    assertEquals(Collections.singletonList("bb"), attributes);
  }

  @Test
  void updateExtractorChopsToRootAndResolvesName() {
    List<String> attributes =
        UpdateExpressionParser.extractAttributes(
            "SET #a.b = :v", Collections.singletonMap("#a", "root"));
    assertEquals(Collections.singletonList("root"), attributes);
  }

  private static DynamoDbEncryptionTransforms clientWithSearch(
      StandardBeaconHasher beacon, Map<String, byte[]> keys) {
    SearchInfo search =
        new SearchInfo(
            BeaconVersion.of(Collections.singletonList(beacon)),
            new LiteralBeaconKeyProvider(keys),
            Optional.empty(),
            new WritePartitions(1, null, "t", "t"));
    TableConfig table =
        TableConfig.builder()
            .logicalTableName(TABLE)
            .partitionKeyName("pk")
            .plaintextOverride(PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ)
            .attributeActionsOnEncrypt(Collections.emptyMap())
            .itemCryptor(new MarkerCryptor())
            .search(search)
            .build();
    return new DynamoDbEncryptionTransforms(
        Collections.singletonMap(TABLE, table), Collections.emptyMap());
  }

  // A request with no table name fails before the table lookup; it never reads as a table with no
  // configuration, whose items would pass through unencrypted. The Dafny-compiled Java fails the
  // same way: converting a request with no TableName to Dafny throws NullPointerException.
  @Test
  void everyTransformRefusesARequestWithNoTableName() {
    DynamoDbEncryptionTransforms client = client();
    Map<String, AttributeValue> item =
        Collections.singletonMap("secret", AttributeValue.fromS("value"));
    PutItemRequest put = PutItemRequest.builder().item(item).build();
    GetItemRequest get = GetItemRequest.builder().key(item).build();
    DeleteItemRequest delete = DeleteItemRequest.builder().key(item).build();
    UpdateItemRequest update = UpdateItemRequest.builder().key(item).build();
    QueryRequest query = QueryRequest.builder().build();
    ScanRequest scan = ScanRequest.builder().build();
    TransactGetItemsRequest transactGet =
        TransactGetItemsRequest.builder()
            .transactItems(TransactGetItem.builder().get(Get.builder().key(item).build()).build())
            .build();
    // The second item has no table name, so a check of the first item alone misses it.
    TransactGetItemsRequest transactGetSecondUnnamed =
        TransactGetItemsRequest.builder()
            .transactItems(
                TransactGetItem.builder()
                    .get(Get.builder().tableName(TABLE).key(item).build())
                    .build(),
                TransactGetItem.builder().get(Get.builder().key(item).build()).build())
            .build();
    // The batch operations key their requests by table name; the SDK keeps a null key. The named
    // key comes first, so a check of the first key alone misses the null one.
    Map<String, KeysAndAttributes> getsByTable = new LinkedHashMap<>();
    getsByTable.put(
        TABLE, KeysAndAttributes.builder().keys(Collections.singletonList(item)).build());
    getsByTable.put(
        null, KeysAndAttributes.builder().keys(Collections.singletonList(item)).build());
    BatchGetItemRequest batchGet = BatchGetItemRequest.builder().requestItems(getsByTable).build();
    Map<String, List<WriteRequest>> writesByTable = new LinkedHashMap<>();
    writesByTable.put(
        TABLE,
        Collections.singletonList(
            WriteRequest.builder().putRequest(PutRequest.builder().item(item).build()).build()));
    writesByTable.put(
        null,
        Collections.singletonList(
            WriteRequest.builder().putRequest(PutRequest.builder().item(item).build()).build()));
    BatchWriteItemRequest batchWrite =
        BatchWriteItemRequest.builder().requestItems(writesByTable).build();
    Map<String, Executable> transforms = new LinkedHashMap<>();
    transforms.put("PutItem input", () -> client.putItemInputTransform(put));
    transforms.put(
        "PutItem output",
        () -> client.putItemOutputTransform(put, PutItemResponse.builder().build()));
    transforms.put("GetItem input", () -> client.getItemInputTransform(get));
    transforms.put(
        "GetItem output",
        () -> client.getItemOutputTransform(get, GetItemResponse.builder().build()));
    transforms.put("DeleteItem input", () -> client.deleteItemInputTransform(delete));
    transforms.put(
        "DeleteItem output",
        () -> client.deleteItemOutputTransform(delete, DeleteItemResponse.builder().build()));
    transforms.put("UpdateItem input", () -> client.updateItemInputTransform(update));
    transforms.put(
        "UpdateItem output",
        () -> client.updateItemOutputTransform(update, UpdateItemResponse.builder().build()));
    transforms.put("Query input", () -> client.queryInputTransform(query));
    transforms.put(
        "Query output", () -> client.queryOutputTransform(query, QueryResponse.builder().build()));
    transforms.put("numberOfQueries", () -> client.numberOfQueries(query));
    transforms.put("Scan input", () -> client.scanInputTransform(scan));
    transforms.put(
        "Scan output", () -> client.scanOutputTransform(scan, ScanResponse.builder().build()));
    transforms.put(
        "TransactGetItems input", () -> client.transactGetItemsInputTransform(transactGet));
    transforms.put(
        "TransactGetItems output",
        () ->
            client.transactGetItemsOutputTransform(
                transactGet,
                TransactGetItemsResponse.builder()
                    .responses(ItemResponse.builder().build())
                    .build()));
    transforms.put(
        "TransactGetItems output with no responses",
        () ->
            client.transactGetItemsOutputTransform(
                transactGet, TransactGetItemsResponse.builder().build()));
    transforms.put(
        "TransactGetItems input, second item",
        () -> client.transactGetItemsInputTransform(transactGetSecondUnnamed));
    transforms.put(
        "TransactGetItems output, second item, response count mismatch",
        () ->
            client.transactGetItemsOutputTransform(
                transactGetSecondUnnamed,
                TransactGetItemsResponse.builder()
                    .responses(ItemResponse.builder().build())
                    .build()));
    transforms.put("BatchGetItem input", () -> client.batchGetItemInputTransform(batchGet));
    transforms.put(
        "BatchGetItem output",
        () -> client.batchGetItemOutputTransform(batchGet, BatchGetItemResponse.builder().build()));
    transforms.put("BatchWriteItem input", () -> client.batchWriteItemInputTransform(batchWrite));
    transforms.put(
        "BatchWriteItem output",
        () ->
            client.batchWriteItemOutputTransform(
                batchWrite, BatchWriteItemResponse.builder().build()));
    transforms.put("itemEncryptor", () -> client.itemEncryptor(null));
    transforms.put("resolveCompoundBeacons", () -> client.resolveCompoundBeacons(null, item));
    transforms.put("resolveVirtualFields", () -> client.resolveVirtualFields(null, item));
    transforms.put(
        "TransactWriteItems put",
        () ->
            client.transactWriteItemsInputTransform(
                transactWrite(TransactWriteItem.builder().put(Put.builder().item(item).build()))));
    transforms.put(
        "TransactWriteItems output",
        () ->
            client.transactWriteItemsOutputTransform(
                transactWrite(TransactWriteItem.builder().put(Put.builder().item(item).build())),
                TransactWriteItemsResponse.builder().build()));
    // The transforms check the delete before the put, so a check of the first action alone misses
    // the put's missing name.
    transforms.put(
        "TransactWriteItems, second action of an item",
        () ->
            client.transactWriteItemsInputTransform(
                transactWrite(
                    TransactWriteItem.builder()
                        .delete(Delete.builder().tableName(TABLE).key(item).build())
                        .put(Put.builder().item(item).build()))));
    transforms.put(
        "TransactWriteItems update",
        () ->
            client.transactWriteItemsInputTransform(
                transactWrite(
                    TransactWriteItem.builder().update(Update.builder().key(item).build()))));
    transforms.put(
        "TransactWriteItems delete",
        () ->
            client.transactWriteItemsInputTransform(
                transactWrite(
                    TransactWriteItem.builder().delete(Delete.builder().key(item).build()))));
    transforms.put(
        "TransactWriteItems condition check",
        () ->
            client.transactWriteItemsInputTransform(
                transactWrite(
                    TransactWriteItem.builder()
                        .conditionCheck(ConditionCheck.builder().key(item).build()))));
    assertAll(
        transforms.entrySet().stream()
            .map(
                transform ->
                    (Executable)
                        () -> {
                          NullPointerException thrown =
                              assertThrowsExactly(
                                  NullPointerException.class,
                                  transform.getValue(),
                                  transform.getKey());
                          assertEquals(
                              "tableName must not be null.",
                              thrown.getMessage(),
                              transform.getKey());
                        }));
  }

  // Converting the whole request to Dafny comes before Dafny's check that every item names an
  // action, so a missing table name in a later item wins over an earlier item with no action.
  @Test
  void aTransactWriteTableNameIsCheckedBeforeAnyItemsAction() {
    TransactWriteItemsRequest request =
        TransactWriteItemsRequest.builder()
            .transactItems(
                TransactWriteItem.builder().build(),
                TransactWriteItem.builder().put(Put.builder().build()).build())
            .build();
    NullPointerException thrown =
        assertThrowsExactly(
            NullPointerException.class, () -> client().transactWriteItemsInputTransform(request));
    assertEquals("tableName must not be null.", thrown.getMessage());
  }

  private static TransactWriteItemsRequest transactWrite(TransactWriteItem.Builder item) {
    return TransactWriteItemsRequest.builder().transactItems(item.build()).build();
  }

  @Test
  void putInputWritesBeaconAndVersionTag() {
    byte[] key = new byte[64];
    java.util.Arrays.fill(key, (byte) 7);
    StandardBeaconHasher beacon = StandardBeaconHasher.create("std4", 16, "std4", false, 0);
    Map<String, byte[]> keys = Collections.singletonMap("std4", key);
    Map<String, AttributeValue> item =
        Collections.singletonMap("std4", AttributeValue.fromS("alpha"));

    PutItemRequest out =
        clientWithSearch(beacon, keys)
            .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(item).build());

    String expected =
        BeaconVersion.of(Collections.singletonList(beacon))
            .generateEncryptedBeacons(item, keys, 0)
            .get("aws_dbe_b_std4")
            .s();
    assertEquals(expected, out.item().get("aws_dbe_b_std4").s());
    assertEquals(" ", out.item().get("aws_dbe_v_1").s());
  }

  @Test
  void putInputSkipsPartOnlyBeacon() {
    byte[] key = new byte[64];
    StandardBeaconHasher partOnly =
        StandardBeaconHasher.create("po", 16, "po", false, 0, null, true);
    PutItemRequest out =
        clientWithSearch(partOnly, Collections.singletonMap("po", key))
            .putItemInputTransform(
                PutItemRequest.builder()
                    .tableName(TABLE)
                    .item(Collections.singletonMap("po", AttributeValue.fromS("x")))
                    .build());

    assertFalse(out.item().containsKey("aws_dbe_b_po"));
    assertTrue(out.item().containsKey("aws_dbe_v_1"));
  }

  @Test
  void getOutputStripsVersionTagAndBeacons() {
    GetItemResponse response =
        GetItemResponse.builder()
            .item(
                TestMaps.mapOf(
                    "a",
                    AttributeValue.fromS("x"),
                    "aws_dbe_v_1",
                    AttributeValue.fromS(" "),
                    "aws_dbe_b_std4",
                    AttributeValue.fromS("abcd"),
                    MARKER,
                    AttributeValue.fromS("1")))
            .build();
    GetItemResponse out =
        client()
            .getItemOutputTransform(GetItemRequest.builder().tableName(TABLE).build(), response);

    assertFalse(out.item().containsKey("aws_dbe_v_1"));
    assertFalse(out.item().containsKey("aws_dbe_b_std4"));
    assertTrue(out.item().containsKey("a"));
  }

  // The transforms' public item encryptor reads what putItemInputTransform wrote, and repeated
  // calls return one instance.
  @Test
  void itemEncryptorReadsWhatAPutWrote() {
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(rawAesTable(TABLE), rawAesTable("other_table"))
            .build();
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "secret", AttributeValue.fromS("hidden"));
    Map<String, AttributeValue> written =
        transforms
            .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(item).build())
            .item();

    DynamoDbItemEncryptor encryptor = transforms.itemEncryptor(TABLE);

    assertSame(encryptor, transforms.itemEncryptor(TABLE));
    assertEquals(item, encryptor.decryptItem(written).plaintextItem());
    // The other table's encryptor binds another logical table name, so it can't read the item.
    assertThrowsExactly(
        VerificationFailedException.class,
        () -> transforms.itemEncryptor("other_table").decryptItem(written));
  }

  // rawAesTable sets no logical table name, so the table name is bound into the item: an item
  // encryptor given the table name as its logical table name reads the item, and one given
  // another name can't.
  @Test
  void aTableWithNoLogicalTableNameBindsTheTableName() {
    DynamoDbTableEncryptionConfig table = rawAesTable(TABLE);
    Map<String, AttributeValue> item =
        TestMaps.mapOf(
            "pk", AttributeValue.fromS("key"),
            "secret", AttributeValue.fromS("hidden"));
    Map<String, AttributeValue> written =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(table)
            .build()
            .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(item).build())
            .item();

    DynamoDbItemEncryptor.Builder reader =
        DynamoDbItemEncryptor.builder().schema(table.schema()).keyring(table.keyring().get());

    assertEquals(item, reader.logicalTableName(TABLE).build().decryptItem(written).plaintextItem());
    assertThrowsExactly(
        VerificationFailedException.class,
        () -> reader.logicalTableName(TABLE + "-other").build().decryptItem(written));
  }

  // Dafny PutItemTransform reaches the item encryptor's attribute-name check (65535 characters).
  @Test
  void putInputRejectsAnAttributeNameOver65535Characters() {
    String name = TestStrings.repeat("a", 65536);
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                DynamoDbTableEncryptionConfig.builder()
                    .tableName(TABLE)
                    .schema(
                        ItemEncryptionSchema.builder()
                            .partitionKeyName("pk")
                            .encryptAndSign(name)
                            .build())
                    .keyring(rawAesTable(TABLE).keyring().get())
                    .build())
            .build();
    PutItemRequest put =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(
                TestMaps.mapOf("pk", AttributeValue.fromS("key"), name, AttributeValue.fromS("v")))
            .build();

    assertEquals(
        "Attribute name must be at most 65535 UTF-16 code units long.",
        assertThrowsExactly(InvalidItemException.class, () -> transforms.putItemInputTransform(put))
            .getMessage());
  }

  // test/DDBSupport.dfy TestQueryInputForBeaconsRejectsLongKeyExpression and
  // TestScanInputForBeaconsRejectsLongFilterExpression: 4096 characters pass, 4097 are refused,
  // with or without beacons.
  @Test
  void queryAndScanRejectAnExpressionOver4096Characters() {
    String atLimit = TestStrings.repeat(" ", 4096);
    String overLimit = TestStrings.repeat(" ", 4097);
    QueryRequest keyAtLimit =
        QueryRequest.builder().tableName(TABLE).keyConditionExpression(atLimit).build();
    QueryRequest filterAtLimit =
        QueryRequest.builder().tableName(TABLE).filterExpression(atLimit).build();
    ScanRequest scanAtLimit =
        ScanRequest.builder().tableName(TABLE).filterExpression(atLimit).build();
    QueryRequest keyOverLimit =
        QueryRequest.builder().tableName(TABLE).keyConditionExpression(overLimit).build();
    QueryRequest filterOverLimit =
        QueryRequest.builder().tableName(TABLE).filterExpression(overLimit).build();
    ScanRequest scanOverLimit =
        ScanRequest.builder().tableName(TABLE).filterExpression(overLimit).build();

    assertSame(keyAtLimit, client().queryInputTransform(keyAtLimit));
    assertSame(filterAtLimit, client().queryInputTransform(filterAtLimit));
    assertSame(scanAtLimit, client().scanInputTransform(scanAtLimit));
    assertEquals(
        "KeyConditionExpression exceeds maximum length of 4096 characters.",
        assertThrowsExactly(
                UnsupportedRequestException.class, () -> client().queryInputTransform(keyOverLimit))
            .getMessage());
    assertEquals(
        "FilterExpression exceeds maximum length of 4096 characters.",
        assertThrowsExactly(
                UnsupportedRequestException.class,
                () -> client().queryInputTransform(filterOverLimit))
            .getMessage());
    assertEquals(
        "FilterExpression exceeds maximum length of 4096 characters.",
        assertThrowsExactly(
                UnsupportedRequestException.class, () -> client().scanInputTransform(scanOverLimit))
            .getMessage());
  }

  // DDBSupport.dfy QueryOutputForBeacons and ScanOutputForBeacons repeat the check, after
  // decrypting, on the original request, so a request that skipped the input transform fails too.
  @Test
  void queryAndScanOutputsRejectAnExpressionOver4096Characters() {
    String overLimit = TestStrings.repeat(" ", 4097);
    Map<String, AttributeValue> stored =
        TestMaps.mapOf("pk", AttributeValue.fromS("key"), MARKER, AttributeValue.fromS("1"));
    QueryRequest query =
        QueryRequest.builder().tableName(TABLE).keyConditionExpression(overLimit).build();
    ScanRequest scan = ScanRequest.builder().tableName(TABLE).filterExpression(overLimit).build();

    assertThrowsExactly(
        UnsupportedRequestException.class,
        () ->
            client()
                .queryOutputTransform(
                    query,
                    QueryResponse.builder().items(Collections.singletonList(stored)).build()));
    assertThrowsExactly(
        UnsupportedRequestException.class,
        () ->
            client()
                .scanOutputTransform(
                    scan, ScanResponse.builder().items(Collections.singletonList(stored)).build()));
  }

  // The same limit on a table with beacons, where the expression parser would run: on input before
  // beaconizing, and on output after decrypting and before filtering.
  @Test
  void queryAndScanWithBeaconsRejectAnExpressionOver4096Characters() {
    DynamoDbEncryptionTransforms client =
        clientWithSearch(
            StandardBeaconHasher.create("std4", 16, "std4", false, 0),
            Collections.singletonMap("std4", new byte[64]));
    String overLimit = TestStrings.repeat(" ", 4097);
    QueryRequest query =
        QueryRequest.builder().tableName(TABLE).filterExpression(overLimit).build();
    ScanRequest scan = ScanRequest.builder().tableName(TABLE).filterExpression(overLimit).build();
    Map<String, AttributeValue> stored =
        TestMaps.mapOf("pk", AttributeValue.fromS("key"), MARKER, AttributeValue.fromS("1"));

    assertThrowsExactly(
        UnsupportedRequestException.class, () -> client.queryInputTransform(query), "query input");
    assertThrowsExactly(
        UnsupportedRequestException.class, () -> client.scanInputTransform(scan), "scan input");
    assertEquals(
        "FilterExpression exceeds maximum length of 4096 characters.",
        assertThrowsExactly(
                UnsupportedRequestException.class,
                () ->
                    client.queryOutputTransform(
                        query,
                        QueryResponse.builder().items(Collections.singletonList(stored)).build()),
                "query output")
            .getMessage());
    assertEquals(
        "FilterExpression exceeds maximum length of 4096 characters.",
        assertThrowsExactly(
                UnsupportedRequestException.class,
                () ->
                    client.scanOutputTransform(
                        scan,
                        ScanResponse.builder().items(Collections.singletonList(stored)).build()),
                "scan output")
            .getMessage());
  }

  // TransactWriteItemsTransform.dfy requires every item to name an action before it checks any
  // item's expressions, so an empty second item wins over a refused update in the first.
  @Test
  void transactWriteRejectsAnEmptyItemBeforeCheckingExpressions() {
    TransactWriteItem refusedUpdate =
        TransactWriteItem.builder()
            .update(
                software.amazon.awssdk.services.dynamodb.model.Update.builder()
                    .tableName(TABLE)
                    .key(Collections.singletonMap("pk", AttributeValue.fromS("key")))
                    .updateExpression("SET signedAttr = :v")
                    .build())
            .build();
    TransactWriteItemsRequest request =
        TransactWriteItemsRequest.builder()
            .transactItems(refusedUpdate, TransactWriteItem.builder().build())
            .build();
    DynamoDbEncryptionTransforms client =
        clientWithActions(
            PlaintextOverride.FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ,
            Collections.singletonMap("signedAttr", CryptoAction.SIGN_ONLY));

    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> client.transactWriteItemsInputTransform(request));
    assertEquals(
        "Each item in TransactWriteItems must specify at least one supported operation.",
        thrown.getMessage());
  }

  @Test
  void itemEncryptorRejectsAnUnconfiguredTable() {
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder().tableConfigs(rawAesTable(TABLE)).build();

    assertThrowsExactly(ValidationException.class, () -> transforms.itemEncryptor("unconfigured"));
    assertThrowsExactly(NullPointerException.class, () -> transforms.itemEncryptor(null));
  }

  private static DynamoDbTableEncryptionConfig rawAesTable(String tableName) {
    return DynamoDbTableEncryptionConfig.builder()
        .tableName(tableName)
        .schema(
            ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").build())
        .keyring(
            RawAesKeyring.builder()
                .keyNamespace("ns")
                .keyName("name")
                .wrappingKey(new byte[32])
                .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                .build())
        .build();
  }
}
