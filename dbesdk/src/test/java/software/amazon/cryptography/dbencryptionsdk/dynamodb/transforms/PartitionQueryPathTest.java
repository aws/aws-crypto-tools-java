// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.CompoundBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedPart;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyDerivation;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * The partition a Query names in {@code :aws_dbe_partition} and how its beacons are rewritten for
 * it (DDBSupport.dfy ExtractPartition, QueryInputForBeacons, TestPartitionForScan; FilterExpr.dfy
 * GetNumQueries, DoBeaconize).
 */
class PartitionQueryPathTest {

  private static final String TABLE = "table";
  private static final byte[] BEACON_KEY =
      "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
  private static final String PARTITION = ":aws_dbe_partition";

  private static DynamoDbEncryptionTransforms transforms(BeaconConfig.Builder beacons) {
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .schema(
                    ItemEncryptionSchema.builder()
                        .partitionKeyName("pk")
                        .encryptAndSign("secret")
                        .encryptAndSign("other")
                        .build())
                .keyring(
                    RawAesKeyring.builder()
                        .keyNamespace("ns")
                        .keyName("name")
                        .wrappingKey(new byte[32])
                        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                        .build())
                .beaconConfig(beacons.build())
                .build())
        .build();
  }

  private static BeaconConfig.Builder beacons(StandardBeacon... standard) {
    return BeaconConfig.builder()
        .standardBeacons(standard)
        .keyStore(TestKeyStore.returning(BEACON_KEY))
        .keySource(
            BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build());
  }

  private static StandardBeacon beacon(String name) {
    return StandardBeacon.builder().name(name).bitLength(16).build();
  }

  private static StandardBeacon beacon(String name, int partitions) {
    return StandardBeacon.builder().name(name).bitLength(16).numberOfPartitions(partitions).build();
  }

  // The beacon value of {@code value} for beacon {@code name}, hashed for {@code partition} with
  // {@code count} partitions.
  private static AttributeValue hashed(String name, String value, int count, int partition) {
    return StandardBeaconHasher.create(name, 16, name, false, count)
        .getHash(
            Collections.singletonMap(name, AttributeValue.fromS(value)),
            BeaconKeyDerivation.deriveBeaconKey(BEACON_KEY, name),
            partition)
        .get();
  }

  private static Map<String, AttributeValue> values(Object... namesAndValues) {
    Map<String, AttributeValue> values = new LinkedHashMap<>();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      values.put((String) namesAndValues[i], (AttributeValue) namesAndValues[i + 1]);
    }
    return values;
  }

  private static QueryRequest query(
      String keyCondition, String filter, Map<String, AttributeValue> values) {
    return QueryRequest.builder()
        .tableName(TABLE)
        .keyConditionExpression(keyCondition)
        .filterExpression(filter)
        .expressionAttributeValues(values)
        .build();
  }

  private static UnsupportedRequestException rejected(
      DynamoDbEncryptionTransforms transforms, QueryRequest query) {
    return assertThrowsExactly(
        UnsupportedRequestException.class, () -> transforms.queryInputTransform(query));
  }

  @Test
  void theNamedPartitionIsTheOneTheBeaconValueIsHashedForAndIsRemoved() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));

    QueryRequest rewritten =
        transforms.queryInputTransform(
            query(
                "secret = :s",
                null,
                values(":s", AttributeValue.fromS("alpha"), PARTITION, AttributeValue.fromN("2"))));

    assertEquals("aws_dbe_b_secret = :s", rewritten.keyConditionExpression());
    assertEquals(
        Collections.singletonMap(":s", hashed("secret", "alpha", 3, 2)),
        rewritten.expressionAttributeValues());
  }

  // The rewrite keeps only the values its expressions use; with no expression to rewrite, the
  // partition is still removed and the other values are kept.
  @Test
  void thePartitionIsRemovedEvenWhenNoExpressionIsRewritten() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));

    QueryRequest rewritten =
        transforms.queryInputTransform(
            query(
                null,
                null,
                values(":x", AttributeValue.fromS("k"), PARTITION, AttributeValue.fromN("0"))));

    assertEquals(
        Collections.singletonMap(":x", AttributeValue.fromS("k")),
        rewritten.expressionAttributeValues());
  }

  @Test
  void aPartitionWithOnePartitionConfiguredIsRejected() {
    DynamoDbEncryptionTransforms transforms = transforms(beacons(beacon("secret")));

    assertEquals(
        "If no partitions are configured, do not specify :aws_dbe_partition",
        rejected(
                transforms,
                query(
                    "pk = :p",
                    null,
                    values(":p", AttributeValue.fromS("k"), PARTITION, AttributeValue.fromN("0"))))
            .getMessage());
  }

  @Test
  void anEncryptedFieldQueriedWithoutAPartitionIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));

    String expected =
        "When numberOfPartitions is greater than one, Values must contain :aws_dbe_partition";
    Map<String, AttributeValue> values =
        values(":p", AttributeValue.fromS("k"), ":s", AttributeValue.fromS("a"));

    assertEquals(
        expected,
        rejected(transforms, query("pk = :p", "secret = :s", values)).getMessage(),
        "in the filter");
    assertEquals(
        expected,
        rejected(transforms, query("secret = :s", "pk = :p", values)).getMessage(),
        "in the key condition");
    QueryRequest named =
        query("pk = :p", "#n = :s", values).toBuilder()
            .expressionAttributeNames(Collections.singletonMap("#n", "secret"))
            .build();
    assertEquals(expected, rejected(transforms, named).getMessage(), "written as #n");
  }

  // A compound beacon is not an encrypted attribute, so a query of one needs no partition.
  @Test
  void aCompoundBeaconQueryNeedsNoPartition() {
    StandardBeacon secret = beacon("secret");
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("compound")
            .separator('.')
            .encrypted(EncryptedPart.builder().beacon(secret).prefix("S-").build())
            .build();
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(secret).compoundBeacons(compound).maximumNumberOfPartitions(3));

    QueryRequest rewritten =
        transforms.queryInputTransform(
            query("compound = :c", null, values(":c", AttributeValue.fromS("S-a"))));

    assertEquals("aws_dbe_b_compound = :c", rewritten.keyConditionExpression());
  }

  // Only plaintext attributes are searched, so no partition is needed; partition 0 is used.
  @Test
  void aQueryOfPlaintextAttributesNeedsNoPartition() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));
    QueryRequest query = query("pk = :p", null, values(":p", AttributeValue.fromS("k")));

    QueryRequest rewritten = transforms.queryInputTransform(query);

    assertEquals("pk = :p", rewritten.keyConditionExpression());
    assertEquals(query.expressionAttributeValues(), rewritten.expressionAttributeValues());
  }

  @Test
  void eachMalformedPartitionValueIsRejectedWithItsReason() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));
    Map<AttributeValue, String> reasons = new LinkedHashMap<>();
    reasons.put(AttributeValue.fromS("1"), "Value of :aws_dbe_partition is not numeric (i.e. 'N')");
    reasons.put(AttributeValue.fromN("1.0"), "The character '.' is not a valid decimal digit.");
    reasons.put(AttributeValue.fromN(""), "An empty string is not a valid number.");
    reasons.put(AttributeValue.fromN("-"), "An empty string is not a valid number.");
    reasons.put(AttributeValue.fromN("-1"), "Value of :aws_dbe_partition out of range.");
    reasons.put(AttributeValue.fromN("2147483648"), "Value of :aws_dbe_partition out of range.");
    reasons.put(
        AttributeValue.fromN("3"),
        ":aws_dbe_partition specified in FilterExpression was 3 must be less than the number of partitions: 3");
    reasons.put(
        AttributeValue.fromN("2147483647"),
        ":aws_dbe_partition specified in FilterExpression was 2147483647 must be less than the number of partitions: 3");

    reasons.forEach(
        (partition, reason) ->
            assertEquals(
                reason,
                rejected(
                        transforms,
                        query(
                            "secret = :s",
                            null,
                            values(":s", AttributeValue.fromS("a"), PARTITION, partition)))
                    .getMessage(),
                partition.toString()));
  }

  // The key condition's beacon has 2 partitions, so 2 queries cover the table's 4; partitions 2
  // and 3 are then not queries of their own.
  @Test
  void aPartitionPastTheNumberOfQueriesIsRejected() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret", 2), beacon("other")).maximumNumberOfPartitions(4));

    for (int partition : new int[] {2, 3}) {
      assertEquals(
          "Partition number was "
              + partition
              + " but should have been less than number of queries : 2",
          rejected(
                  transforms,
                  query(
                      "secret = :s",
                      null,
                      values(
                          ":s",
                          AttributeValue.fromS("a"),
                          PARTITION,
                          AttributeValue.fromN(String.valueOf(partition)))))
              .getMessage());
    }
  }

  // Two queries cover a table of 4 partitions, so the query for partition 1 also reads partition
  // 3: the filter on the 4-partition beacon is rewritten for both, joined with OR, and the second
  // rewrite's value gets a new name.
  @Test
  void aQueryCoveringSeveralPartitionsJoinsTheFilterForEachWithOr() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret", 2), beacon("other")).maximumNumberOfPartitions(4));

    QueryRequest rewritten =
        transforms.queryInputTransform(
            query(
                "secret = :s",
                "other = :o",
                values(
                    ":s",
                    AttributeValue.fromS("a"),
                    ":o",
                    AttributeValue.fromS("b"),
                    PARTITION,
                    AttributeValue.fromN("1"))));

    assertEquals("aws_dbe_b_secret = :s", rewritten.keyConditionExpression());
    assertEquals(
        "(aws_dbe_b_other = :o) OR (aws_dbe_b_other = :oAA)", rewritten.filterExpression());
    assertEquals(
        values(
            ":s",
            hashed("secret", "a", 2, 1),
            ":o",
            hashed("other", "b", 4, 1),
            ":oAA",
            hashed("other", "b", 4, 3)),
        rewritten.expressionAttributeValues());
  }

  private static DynamoDbEncryptionTransforms twoQueriesOverFourPartitions() {
    return transforms(beacons(beacon("secret", 2), beacon("other")).maximumNumberOfPartitions(4));
  }

  private static QueryRequest fannedOut(String filter, Map<String, AttributeValue> filterValues) {
    Map<String, AttributeValue> all =
        values(":s", AttributeValue.fromS("a"), PARTITION, AttributeValue.fromN("1"));
    all.putAll(filterValues);
    return query("secret = :s", filter, all);
  }

  // A renamed value is replaced only as a whole name: :o is not part of :oo.
  @Test
  void aRenamedValueIsReplacedOnlyWhereItIsAWholeName() {
    QueryRequest rewritten =
        twoQueriesOverFourPartitions()
            .queryInputTransform(
                fannedOut(
                    "other = :o OR other = :oo",
                    values(":o", AttributeValue.fromS("b"), ":oo", AttributeValue.fromS("c"))));

    assertEquals(
        "(aws_dbe_b_other = :o OR aws_dbe_b_other = :oo) OR (aws_dbe_b_other = :oAA OR aws_dbe_b_other = :ooAA)",
        rewritten.filterExpression());
    assertEquals(hashed("other", "c", 4, 3), rewritten.expressionAttributeValues().get(":ooAA"));
  }

  // :oAA already holds another value, so the second rewrite's :o becomes :oAB.
  @Test
  void aNewValueNameSkipsANameThatHoldsAnotherValue() {
    QueryRequest rewritten =
        twoQueriesOverFourPartitions()
            .queryInputTransform(
                fannedOut(
                    "other = :o AND pk = :oAA",
                    values(":o", AttributeValue.fromS("b"), ":oAA", AttributeValue.fromS("k"))));

    assertEquals(
        "(aws_dbe_b_other = :o AND pk = :oAA) OR (aws_dbe_b_other = :oAB AND pk = :oAA)",
        rewritten.filterExpression());
    assertEquals(hashed("other", "b", 4, 3), rewritten.expressionAttributeValues().get(":oAB"));
  }

  // A filter that every covered partition rewrites the same way appears once.
  @Test
  void aFilterThatIsTheSameForEachPartitionIsNotRepeated() {
    QueryRequest rewritten =
        twoQueriesOverFourPartitions()
            .queryInputTransform(fannedOut("pk = :p", values(":p", AttributeValue.fromS("k"))));

    assertEquals("pk = :p", rewritten.filterExpression());
  }

  // GetNumQueries matches a beacon by the attribute as written, so #s, which names the 2-partition
  // beacon, counts as one query and only partition 0 is accepted (Dafny's behavior).
  @Test
  void aKeyConditionAttributeWrittenAsANameCountsAsOneQuery() {
    QueryRequest query =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression("#s = :s")
            .expressionAttributeNames(Collections.singletonMap("#s", "secret"))
            .expressionAttributeValues(
                values(":s", AttributeValue.fromS("a"), PARTITION, AttributeValue.fromN("1")))
            .build();

    assertEquals(
        "Partition number was 1 but should have been less than number of queries : 1",
        rejected(twoQueriesOverFourPartitions(), query).getMessage());
  }

  // Encrypted parts over beacons of 2 and 3 partitions need lcm(2, 3) = 6 queries of 8, and one
  // part alone its own 2; a value that matches no part, has its parts in no constructor's order, or
  // is not a string counts as one.
  @Test
  void aCompoundBeaconNeedsTheLeastCommonMultipleOfItsPartsQueries() {
    StandardBeacon secret = beacon("secret", 2);
    StandardBeacon other = beacon("other", 3);
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("compound")
            .separator('.')
            .encrypted(
                EncryptedPart.builder().beacon(secret).prefix("S-").build(),
                EncryptedPart.builder().beacon(other).prefix("T-").build())
            .build();
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(secret, other).compoundBeacons(compound).maximumNumberOfPartitions(8));
    Map<AttributeValue, Integer> queries = new LinkedHashMap<>();
    queries.put(AttributeValue.fromS("S-a.T-b"), 6);
    queries.put(AttributeValue.fromS("S-a"), 2);
    queries.put(AttributeValue.fromS("X-a"), 1);
    queries.put(AttributeValue.fromS("T-b.S-a"), 1);
    queries.put(AttributeValue.fromN("5"), 1);

    queries.forEach(
        (value, expected) ->
            assertEquals(
                "Partition number was 7 but should have been less than number of queries : "
                    + expected,
                rejected(
                        transforms,
                        query(
                            "compound = :c",
                            null,
                            values(":c", value, PARTITION, AttributeValue.fromN("7"))))
                    .getMessage(),
                value.toString()));
  }

  @Test
  void aKeyConditionValueMissingFromTheValuesIsRejected() {
    assertEquals(
        ":t not found in ExpressionAttributeValueMap",
        rejected(
                twoQueriesOverFourPartitions(),
                query(
                    "secret = :t",
                    null,
                    values(":s", AttributeValue.fromS("a"), PARTITION, AttributeValue.fromN("1"))))
            .getMessage());
  }

  // A Scan is one query, so its filter is rewritten for every partition and joined with OR.
  @Test
  void aScanFilterIsRewrittenForEveryPartition() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret"), beacon("other")).maximumNumberOfPartitions(3));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("other = :o")
            .expressionAttributeValues(values(":o", AttributeValue.fromS("b")))
            .build();

    ScanRequest rewritten = transforms.scanInputTransform(scan);

    assertEquals(
        "(aws_dbe_b_other = :o) OR (aws_dbe_b_other = :oAA) OR (aws_dbe_b_other = :oAB)",
        rewritten.filterExpression());
    assertEquals(
        values(
            ":o",
            hashed("other", "b", 3, 0),
            ":oAA",
            hashed("other", "b", 3, 1),
            ":oAB",
            hashed("other", "b", 3, 2)),
        rewritten.expressionAttributeValues());
  }

  // With no expression to rewrite, a partition that was the only value leaves no values, not an
  // empty map, which DynamoDB rejects.
  @Test
  void aPartitionThatWasTheOnlyValueLeavesNoValues() {
    DynamoDbEncryptionTransforms transforms =
        transforms(beacons(beacon("secret")).maximumNumberOfPartitions(3));

    QueryRequest rewritten =
        transforms.queryInputTransform(
            query(null, null, values(PARTITION, AttributeValue.fromN("0"))));

    assertFalse(rewritten.hasExpressionAttributeValues());
  }

  @Test
  void aScanNamingAPartitionIsRejectedWhateverTheMaximum() {
    for (int maximum : new int[] {1, 3}) {
      DynamoDbEncryptionTransforms transforms =
          transforms(beacons(beacon("secret")).maximumNumberOfPartitions(maximum));
      ScanRequest scan =
          ScanRequest.builder()
              .tableName(TABLE)
              .filterExpression("pk = :p")
              .expressionAttributeValues(
                  values(":p", AttributeValue.fromS("k"), PARTITION, AttributeValue.fromN("0")))
              .build();

      assertEquals(
          "A value for :aws_dbe_partition must not be specified for Scan operations.",
          assertThrowsExactly(
                  UnsupportedRequestException.class, () -> transforms.scanInputTransform(scan))
              .getMessage(),
          "maximum " + maximum);
    }
  }
}
