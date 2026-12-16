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
    > sdkItem
  ) {
    Map<String, AttributeValue> out = new LinkedHashMap<>(sdkItem.size());
    for (Map.Entry<
      String,
      software.amazon.awssdk.services.dynamodb.model.AttributeValue
    > e : sdkItem.entrySet()) {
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
      return sdkAttributeBuilder().s(attributeValue.getS()).build();
    }
    if (attributeValue.getN() != null) {
      return sdkAttributeBuilder().n(attributeValue.getN()).build();
    }
    if (attributeValue.getB() != null) {
      return sdkAttributeBuilder().b(toSdkBytes(attributeValue.getB())).build();
    }
    if (attributeValue.isBool() != null) {
      return sdkAttributeBuilder().bool(attributeValue.isBool()).build();
    }
    if (attributeValue.isNull() != null) {
      return sdkAttributeBuilder().nul(attributeValue.isNull()).build();
    }
    if (attributeValue.hasSs()) {
      return sdkAttributeBuilder().ss(attributeValue.getSs()).build();
    }
    if (attributeValue.hasNs()) {
      return sdkAttributeBuilder().ns(attributeValue.getNs()).build();
    }
    if (attributeValue.hasBs()) {
      List<SdkBytes> binarySet = new ArrayList<>(attributeValue.getBs().size());
      for (ByteBuffer buffer : attributeValue.getBs()) {
        binarySet.add(toSdkBytes(buffer));
      }
      return sdkAttributeBuilder().bs(binarySet).build();
    }
    if (attributeValue.hasL()) {
      List<software.amazon.awssdk.services.dynamodb.model.AttributeValue> list =
        new ArrayList<>(attributeValue.getL().size());
      for (AttributeValue element : attributeValue.getL()) {
        list.add(toDynamoDbAttribute(name, element));
      }
      return sdkAttributeBuilder().l(list).build();
    }
    if (attributeValue.hasM()) {
      Map<
        String,
        software.amazon.awssdk.services.dynamodb.model.AttributeValue
      > map = new LinkedHashMap<>(attributeValue.getM().size());
      for (Map.Entry<String, AttributeValue> e : attributeValue.getM().entrySet()) {
        map.put(e.getKey(), toDynamoDbAttribute(e.getKey(), e.getValue()));
      }
      return sdkAttributeBuilder().m(map).build();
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
    software.amazon.awssdk.services.dynamodb.model.AttributeValue sdkValue
  ) {
    if (sdkValue.s() != null) {
      return AttributeValue.builder().s(sdkValue.s()).build();
    }
    if (sdkValue.n() != null) {
      return AttributeValue.builder().n(sdkValue.n()).build();
    }
    if (sdkValue.b() != null) {
      return AttributeValue
        .builder()
        .b(ByteBuffer.wrap(sdkValue.b().asByteArray()))
        .build();
    }
    if (sdkValue.bool() != null) {
      return AttributeValue.builder().bool(sdkValue.bool()).build();
    }
    if (sdkValue.nul() != null) {
      return AttributeValue.builder().nullMember(sdkValue.nul()).build();
    }
    if (sdkValue.hasSs()) {
      return AttributeValue.builder().ss(sdkValue.ss()).build();
    }
    if (sdkValue.hasNs()) {
      return AttributeValue.builder().ns(sdkValue.ns()).build();
    }
    if (sdkValue.hasBs()) {
      List<ByteBuffer> binarySet = new ArrayList<>(sdkValue.bs().size());
      for (SdkBytes element : sdkValue.bs()) {
        binarySet.add(ByteBuffer.wrap(element.asByteArray()));
      }
      return AttributeValue.builder().bs(binarySet).build();
    }
    if (sdkValue.hasL()) {
      List<AttributeValue> list = new ArrayList<>(sdkValue.l().size());
      for (software.amazon.awssdk.services.dynamodb.model.AttributeValue element : sdkValue.l()) {
        list.add(toModelAttribute(name, element));
      }
      return AttributeValue.builder().l(list).build();
    }
    if (sdkValue.hasM()) {
      Map<String, AttributeValue> map = new LinkedHashMap<>(sdkValue.m().size());
      for (Map.Entry<
        String,
        software.amazon.awssdk.services.dynamodb.model.AttributeValue
      > e : sdkValue.m().entrySet()) {
        map.put(e.getKey(), toModelAttribute(e.getKey(), e.getValue()));
      }
      return AttributeValue.builder().m(map).build();
    }
    throw new IllegalStateException(
      "DBE returned attribute '" +
      name +
      "' with an unsupported kind " +
      "(supported: S, N, B, BOOL, NULL, SS, NS, BS, L, M)"
    );
  }

  private static software.amazon.awssdk.services.dynamodb.model.AttributeValue.Builder sdkAttributeBuilder() {
    return software.amazon.awssdk.services.dynamodb.model.AttributeValue.builder();
  }

  private static SdkBytes toSdkBytes(ByteBuffer buffer) {
    byte[] copy = new byte[buffer.remaining()];
    buffer.duplicate().get(copy);
    return SdkBytes.fromByteArray(copy);
  }
}
