// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.DataKeyBranchKeyIds;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconConfigConverter.BeaconKeyField;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyProvider;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyId;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyMap;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.QueryCount;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.ParsedHeader;

/**
 * A table's searchable-encryption write path: adds the beacon version tag before encryption and the
 * {@code aws_dbe_b_*} encrypted beacons after. Mirrors the Dafny {@code AddSignedBeacons} + {@code
 * GetEncryptedBeacons} on a table's {@code SearchInfo}, composing the already-native {@link
 * BeaconVersion}.
 *
 * <p>The per-beacon HMAC keys come from a {@link BeaconKeyProvider}: configured directly (literal)
 * or retrieved from a key store and cached. Each write's partition comes from {@link
 * #writePartition}, and its signed and encrypted beacons are computed for that partition. A Query
 * names its partition in {@code :aws_dbe_partition}.
 *
 * <p>Standard and compound beacons (including virtual-field sources) are supported: the
 * fully-signed compound beacons are written by {@link #addSignedBeacons} before encryption, and the
 * standard beacons plus the compound beacons with an encrypted part are written by {@link
 * #encryptedBeacons} after.
 *
 * <p>On a multi-tenant table ({@code beaconKeyField} present) each tenant has its own beacon key: a
 * write uses the one for the branch key that wraps the item's data key ({@link
 * DataKeyBranchKeyIds}), and a Query or Scan the one for the tenant it names in that field ({@link
 * BeaconKeyIds}).
 */
final class SearchInfo {

  /** Written before encryption so a reader can tell which beacon version wrote the item. */
  static final String VERSION_TAG = "aws_dbe_v_1";

  private final BeaconVersion beaconVersion;
  private final BeaconKeyProvider keySource;
  private final Optional<BeaconKeyField> beaconKeyField;
  private final WritePartitions writePartitions;

  SearchInfo(
      BeaconVersion beaconVersion,
      BeaconKeyProvider keySource,
      Optional<BeaconKeyField> beaconKeyField,
      WritePartitions writePartitions) {
    this.beaconVersion = beaconVersion;
    this.keySource = keySource;
    this.beaconKeyField = beaconKeyField;
    this.writePartitions = writePartitions;
  }

  /**
   * The partition {@code item} is written to, chosen once per written item before its beacons.
   *
   * @throws software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException if
   *     the partition selector returns a partition out of range
   */
  int writePartition(Map<String, AttributeValue> item) {
    return writePartitions.partitionFor(item);
  }

  /**
   * How many queries a key condition needs to read every partition of its beacons (DDBSupport.dfy
   * {@code GetNumberOfQueries}).
   *
   * @throws UnsupportedRequestException if the key condition is over 4096 characters or uses a
   *     value that {@code values} doesn't hold
   */
  int numberOfQueries(String keyCondition, Map<String, AttributeValue> values) {
    return QueryCount.numberOfQueries(
        beaconVersion, writePartitions.numberOfPartitions(), keyCondition, values);
  }

  /**
   * A Query's key and filter expressions rewritten into beacon form (DDBSupport.dfy {@code
   * QueryInputForBeacons}) for the partition it names in {@code :aws_dbe_partition}, which is
   * removed from the values. A multi-tenant query's tenant is found first.
   *
   * @throws UnsupportedRequestException if the query names more than one tenant, the partition is
   *     missing, malformed or out of range, or the expressions can't be rewritten
   */
  ExpressionContext beaconizeQuery(ExpressionContext context) {
    MaybeKeyId keyId = keyIdFor(context);
    int maximum = writePartitions.numberOfPartitions();
    QueryPartitions.Extracted extracted =
        QueryPartitions.extractPartition(
            maximum,
            context.keyExpression(),
            context.filterExpression(),
            context.names(),
            context.values(),
            beaconVersion);
    int queries = numberOfQueries(context.keyExpression(), context.values());
    if (queries <= extracted.partition()) {
      throw UnsupportedRequestException.builder()
          .message(
              "Partition number was "
                  + extracted.partition()
                  + " but should have been less than number of queries : "
                  + queries)
          .build();
    }
    ExpressionContext withoutPartition =
        new ExpressionContext(
            context.keyExpression(),
            context.filterExpression(),
            extracted.values(),
            context.names());
    if (withoutPartition.keyExpression() == null && withoutPartition.filterExpression() == null) {
      return withoutPartition;
    }
    MaybeKeyMap keys = keySource.getKeyMap(keyId);
    return QueryPartitions.beaconize(
        beaconVersion, withoutPartition, keys, extracted.partition(), queries, maximum);
  }

  /**
   * A Scan's filter expression rewritten into beacon form (DDBSupport.dfy {@code
   * ScanInputForBeacons}): one query, so the filter is rewritten for every partition and the
   * rewrites are joined with {@code OR}.
   *
   * @throws UnsupportedRequestException if the scan names more than one tenant, the values hold
   *     {@code :aws_dbe_partition}, or the expression can't be rewritten
   */
  ExpressionContext beaconizeScan(ExpressionContext context) {
    MaybeKeyId keyId = keyIdFor(context);
    QueryPartitions.rejectPartitionForScan(context.values());
    if (context.filterExpression() == null) {
      return context;
    }
    MaybeKeyMap keys = keySource.getKeyMap(keyId);
    return QueryPartitions.beaconize(
        beaconVersion, context, keys, 0, 1, writePartitions.numberOfPartitions());
  }

  /**
   * The tenant whose items a multi-tenant Query or Scan returns, read from its original request;
   * empty on a single-key table or when the request names no tenant.
   *
   * @throws UnsupportedRequestException if the request names more than one tenant
   */
  Optional<String> resultBeaconKeyId(ExpressionContext context) {
    MaybeKeyId keyId = keyIdFor(context);
    return keyId instanceof MaybeKeyId.Explicit
        ? Optional.of(((MaybeKeyId.Explicit) keyId).id())
        : Optional.empty();
  }

  // FilterExpr.dfy GetBeaconKeyId: no key ID on a single-key table.
  private MaybeKeyId keyIdFor(ExpressionContext context) {
    if (!beaconKeyField.isPresent()) {
      return new MaybeKeyId.DontUse();
    }
    return BeaconKeyIds.forQuery(
        beaconVersion,
        beaconKeyField.get().name(),
        context.keyExpression(),
        context.filterExpression(),
        context.values(),
        context.names());
  }

  /**
   * Re-filter decrypted Query/Scan results against the original key and filter expressions
   * (DDBSupport {@code QueryOutputForBeacons}/{@code ScanOutputForBeacons}), removing the false
   * positives a beacon query's superset contains. The {@code context} carries the customer's
   * original (pre-rewrite) expressions. The re-filter recomputes beacons keyless from each item, so
   * no key source is consulted (write partition 0).
   */
  List<Map<String, AttributeValue>> filterResults(
      ExpressionContext context, List<Map<String, AttributeValue>> items) {
    return ResultFilter.filterResults(
        beaconVersion,
        items,
        context.keyExpression(),
        context.filterExpression(),
        context.names(),
        context.values(),
        0);
  }

  /**
   * The signed attributes carried into encryption: the fully-signed compound beacons (each as
   * attribute {@code <name>}, from plaintext part values) plus the version tag (a single space).
   * All are authenticated with the rest of the signed item. A multi-tenant table's beacon key field
   * is left out when the schema doesn't sign it.
   *
   * @throws InvalidItemException if a signed beacon's name already exists in the item with a
   *     different value (DDBSupport AddSignedBeacons consistency check)
   */
  Map<String, AttributeValue> addSignedBeacons(Map<String, AttributeValue> item, int partition) {
    Map<String, AttributeValue> signed = beaconVersion.generateSignedBeacons(item, partition);
    for (Map.Entry<String, AttributeValue> entry : signed.entrySet()) {
      AttributeValue existing = item.get(entry.getKey());
      if (existing != null && !existing.equals(entry.getValue())) {
        throw InvalidItemException.builder()
            .message(
                "Signed beacon " + entry.getKey() + " does not match the supplied attribute value.")
            .build();
      }
    }
    Map<String, AttributeValue> out = new LinkedHashMap<>(item);
    beaconKeyField.filter(field -> !field.written()).ifPresent(field -> out.remove(field.name()));
    out.putAll(signed);
    out.put(VERSION_TAG, AttributeValue.fromS(" "));
    return out;
  }

  /**
   * The item's virtual field values, then its compound beacon values (AttributeResolver.dfy {@code
   * Resolve}), both computed in one call so a failure in either fails both, as in Dafny. The
   * partition is chosen first, as for a write, so a selector failure or an out-of-range partition
   * fails the call.
   */
  ResolvedAttributes resolveAttributes(Map<String, AttributeValue> item) {
    int partition = writePartition(item);
    Map<String, String> virtualFields = beaconVersion.virtualFieldValues(item);
    Map<String, String> compoundBeacons = beaconVersion.compoundBeaconValues(item, partition);
    return new ResolvedAttributes(virtualFields, compoundBeacons);
  }

  /** An item's virtual field values and compound beacon values, each by name. */
  static final class ResolvedAttributes {
    private final Map<String, String> virtualFields;
    private final Map<String, String> compoundBeacons;

    ResolvedAttributes(Map<String, String> virtualFields, Map<String, String> compoundBeacons) {
      this.virtualFields = virtualFields;
      this.compoundBeacons = compoundBeacons;
    }

    public Map<String, String> virtualFields() {
      return virtualFields;
    }

    public Map<String, String> compoundBeacons() {
      return compoundBeacons;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof ResolvedAttributes)) {
        return false;
      }
      ResolvedAttributes that = (ResolvedAttributes) other;
      return Objects.equals(virtualFields, that.virtualFields)
          && Objects.equals(compoundBeacons, that.compoundBeacons);
    }

    @Override
    public int hashCode() {
      return Objects.hash(virtualFields, compoundBeacons);
    }

    @Override
    public String toString() {
      return "ResolvedAttributes[virtualFields="
          + virtualFields
          + ", compoundBeacons="
          + compoundBeacons
          + "]";
    }

    static final ResolvedAttributes NONE =
        new ResolvedAttributes(Collections.emptyMap(), Collections.emptyMap());
  }

  /**
   * The {@code aws_dbe_b_*} beacon attributes for the item, appended after encryption; {@code
   * header} is the encryption result's.
   *
   * @throws
   *     software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException
   *     on a multi-tenant table, if the item's data keys are not one hierarchical keyring's
   */
  Map<String, AttributeValue> encryptedBeacons(
      Map<String, AttributeValue> item, int partition, Optional<ParsedHeader> header) {
    MaybeKeyId keyId =
        beaconKeyField.isPresent()
            ? new MaybeKeyId.Explicit(DataKeyBranchKeyIds.ofWrite(header))
            : new MaybeKeyId.DontUse();
    MaybeKeyMap keys = keySource.getKeyMap(keyId);
    if (keys instanceof MaybeKeyMap.Keys) {
      return beaconVersion.generateEncryptedBeacons(
          item, ((MaybeKeyMap.Keys) keys).keys(), partition);
    }
    // A key source gives keys for every write: a fixed key, or the item's explicit key ID.
    throw InternalException.builder().message("No beacon keys for a write.").build();
  }
}
