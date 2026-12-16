// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.model.AttributeValue;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import software.amazon.awssdk.core.SdkBytes;

/**
 * Bridges the two {@code AttributeValue} shapes the test server sees:
 *
 * <ul>
 *   <li>The Smithy-modeled {@link AttributeValue} the wire carries (tagged
 *       union via optional members: S / N / B / BOOL / NULL / SS / NS / BS /
 *       L / M).</li>
 *   <li>The AWS SDK v2 {@link software.amazon.awssdk.services.dynamodb.model.AttributeValue}
 *       DBE's {@code DynamoDbItemEncryptor} consumes and returns.</li>
 * </ul>
 *
 * <p>L (list) and M (map) are recursive: their elements are themselves
 * AttributeValues, so the codec recurses to translate arbitrarily nested items.
 */
public final class DynamoDbItemCodec {

  /** Modeled item map → SDK v2 item map. */
  public Map<
    String,
    software.amazon.awssdk.services.dynamodb.model.AttributeValue
  > toDynamoDb(Map<String, AttributeValue> modeled) {
    Map<
      String,
      software.amazon.awssdk.services.dynamodb.model.AttributeValue
    > out = new LinkedHashMap<>(modeled.size());
    for (Map.Entry<String, AttributeValue> e : modeled.entrySet()) {
      out.put(e.getKey(), toDynamoDbAttribute(e.getKey(), e.getValue()));
    }
    return out;
  }

  /** SDK v2 item map → modeled item map. */
  public Map<String, AttributeValue> toModel(
    Map<
      String,
      software.amazon.awssdk.services.dynamodb.model.AttributeValue
    > dynamoDb
  ) {
    Map<String, AttributeValue> out = new LinkedHashMap<>(dynamoDb.size());
    for (Map.Entry<
      String,
      software.amazon.awssdk.services.dynamodb.model.AttributeValue
    > e : dynamoDb.entrySet()) {
      out.put(e.getKey(), toModelAttribute(e.getKey(), e.getValue()));
    }
    return out;
  }

  // ------------------------------------------------------------------

  private static software.amazon.awssdk.services.dynamodb.model.AttributeValue toDynamoDbAttribute(
    String name,
    AttributeValue attributeValue
  ) {
    // Exactly one variant is expected to be set. If none are, that's a
    // caller bug — surface it rather than emit an empty AttributeValue.
    if (attributeValue.getS() != null) {
      return dynamoDb().s(attributeValue.getS()).build();
    }
    if (attributeValue.getN() != null) {
      return dynamoDb().n(attributeValue.getN()).build();
    }
    if (attributeValue.getB() != null) {
      return dynamoDb().b(toSdkBytes(attributeValue.getB())).build();
    }
    if (attributeValue.isBool() != null) {
      return dynamoDb().bool(attributeValue.isBool()).build();
    }
    if (attributeValue.isNull() != null) {
      return dynamoDb().nul(attributeValue.isNull()).build();
    }
    if (attributeValue.hasSs()) {
      return dynamoDb().ss(attributeValue.getSs()).build();
    }
    if (attributeValue.hasNs()) {
      return dynamoDb().ns(attributeValue.getNs()).build();
    }
    if (attributeValue.hasBs()) {
      List<SdkBytes> bs = new ArrayList<>(attributeValue.getBs().size());
      for (ByteBuffer buffer : attributeValue.getBs()) {
        bs.add(toSdkBytes(buffer));
      }
      return dynamoDb().bs(bs).build();
    }
    if (attributeValue.hasL()) {
      List<software.amazon.awssdk.services.dynamodb.model.AttributeValue> list =
        new ArrayList<>(attributeValue.getL().size());
      for (AttributeValue element : attributeValue.getL()) {
        list.add(toDynamoDbAttribute(name, element));
      }
      return dynamoDb().l(list).build();
    }
    if (attributeValue.hasM()) {
      Map<
        String,
        software.amazon.awssdk.services.dynamodb.model.AttributeValue
      > mm = new LinkedHashMap<>(attributeValue.getM().size());
      for (Map.Entry<String, AttributeValue> e : attributeValue.getM().entrySet()) {
        mm.put(e.getKey(), toDynamoDbAttribute(e.getKey(), e.getValue()));
      }
      return dynamoDb().m(mm).build();
    }
    throw new IllegalArgumentException(
      "Attribute '" +
      name +
      "' has no variant member set " +
      "(expected one of S, N, B, BOOL, NULL, SS, NS, BS, L, M)"
    );
  }

  private static AttributeValue toModelAttribute(
    String name,
    software.amazon.awssdk.services.dynamodb.model.AttributeValue dynamoDb
  ) {
    if (dynamoDb.s() != null) {
      return AttributeValue.builder().s(dynamoDb.s()).build();
    }
    if (dynamoDb.n() != null) {
      return AttributeValue.builder().n(dynamoDb.n()).build();
    }
    if (dynamoDb.b() != null) {
      return AttributeValue
        .builder()
        .b(ByteBuffer.wrap(dynamoDb.b().asByteArray()))
        .build();
    }
    if (dynamoDb.bool() != null) {
      return AttributeValue.builder().bool(dynamoDb.bool()).build();
    }
    if (dynamoDb.nul() != null) {
      return AttributeValue.builder().nullMember(dynamoDb.nul()).build();
    }
    if (dynamoDb.hasSs()) {
      return AttributeValue.builder().ss(dynamoDb.ss()).build();
    }
    if (dynamoDb.hasNs()) {
      return AttributeValue.builder().ns(dynamoDb.ns()).build();
    }
    if (dynamoDb.hasBs()) {
      List<ByteBuffer> bs = new ArrayList<>(dynamoDb.bs().size());
      for (SdkBytes element : dynamoDb.bs()) {
        bs.add(ByteBuffer.wrap(element.asByteArray()));
      }
      return AttributeValue.builder().bs(bs).build();
    }
    if (dynamoDb.hasL()) {
      List<AttributeValue> list = new ArrayList<>(dynamoDb.l().size());
      for (software.amazon.awssdk.services.dynamodb.model.AttributeValue element : dynamoDb.l()) {
        list.add(toModelAttribute(name, element));
      }
      return AttributeValue.builder().l(list).build();
    }
    if (dynamoDb.hasM()) {
      Map<String, AttributeValue> mm = new LinkedHashMap<>(dynamoDb.m().size());
      for (Map.Entry<
        String,
        software.amazon.awssdk.services.dynamodb.model.AttributeValue
      > e : dynamoDb.m().entrySet()) {
        mm.put(e.getKey(), toModelAttribute(e.getKey(), e.getValue()));
      }
      return AttributeValue.builder().m(mm).build();
    }
    throw new IllegalStateException(
      "DBE returned attribute '" +
      name +
      "' with an unsupported kind " +
      "(supported: S, N, B, BOOL, NULL, SS, NS, BS, L, M)"
    );
  }

  private static software.amazon.awssdk.services.dynamodb.model.AttributeValue.Builder dynamoDb() {
    return software.amazon.awssdk.services.dynamodb.model.AttributeValue.builder();
  }

  private static SdkBytes toSdkBytes(ByteBuffer buffer) {
    byte[] copy = new byte[buffer.remaining()];
    buffer.duplicate().get(copy);
    return SdkBytes.fromByteArray(copy);
  }
}
