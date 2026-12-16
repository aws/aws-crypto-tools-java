// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.model.PathAuthItem;
import aws.cryptography.dbesdk.testserver.server.model.PathCryptoItem;
import aws.cryptography.dbesdk.testserver.server.model.StructuredDataTerminal;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.AuthenticateAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.CryptoAction;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.CryptoItem;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Path;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.Terminal;

/**
 * Maps the wire structured-data shapes onto the native StructuredEncryption types
 * and back: {@code StructuredDataMap} (name → terminal), {@code CryptoSchemaMap}
 * (name → Crypto Action), {@code AuthenticateSchemaMap} (name → Authenticate
 * Action), and the path-keyed Crypto and Auth Lists. A terminal carries opaque
 * {@code value} bytes and a 2-byte {@code typeId}, both passed through unchanged.
 */
public final class StructuredDataCodec {

  /** Wire structured-data map → native terminal map. */
  public Map<String, Terminal> toDbe(Map<String, StructuredDataTerminal> wire) {
    Map<String, Terminal> out = new LinkedHashMap<>();
    wire.forEach((name, terminal) -> out.put(name, toNativeTerminal(terminal)));
    return out;
  }

  /** Native terminal map → wire structured-data map. */
  public Map<String, StructuredDataTerminal> toWire(Map<String, Terminal> structure) {
    Map<String, StructuredDataTerminal> out = new LinkedHashMap<>();
    structure.forEach((name, terminal) -> out.put(name, toWireTerminal(terminal)));
    return out;
  }

  /** Wire Crypto Schema → native Crypto Schema. */
  public Map<String, CryptoAction> toDbeCryptoSchema(
    Map<String, aws.cryptography.dbesdk.testserver.server.model.CryptoAction> wire
  ) {
    Map<String, CryptoAction> out = new LinkedHashMap<>();
    wire.forEach((name, action) -> out.put(name, CryptoAction.valueOf(action.getValue())));
    return out;
  }

  /** Wire Authenticate Schema → native Authenticate Schema. */
  public Map<String, AuthenticateAction> toDbeAuthenticateSchema(
    Map<String, aws.cryptography.dbesdk.testserver.server.model.AuthenticateAction> wire
  ) {
    Map<String, AuthenticateAction> out = new LinkedHashMap<>();
    wire.forEach((name, action) ->
      out.put(name, AuthenticateAction.valueOf(action.getValue()))
    );
    return out;
  }

  /** Wire Crypto List → native Crypto List. */
  public List<CryptoItem> toDbeCryptoList(List<PathCryptoItem> wire) {
    List<CryptoItem> out = new ArrayList<>(wire.size());
    for (PathCryptoItem item : wire) {
      out.add(
        new CryptoItem(
          new Path(item.getPath()),
          toNativeTerminal(item.getData()),
          CryptoAction.valueOf(item.getAction().getValue())
        )
      );
    }
    return out;
  }

  /** Wire Auth List → native Auth List. */
  public List<AuthItem> toDbeAuthList(List<PathAuthItem> wire) {
    List<AuthItem> out = new ArrayList<>(wire.size());
    for (PathAuthItem item : wire) {
      out.add(
        new AuthItem(
          new Path(item.getPath()),
          toNativeTerminal(item.getData()),
          AuthenticateAction.valueOf(item.getAction().getValue())
        )
      );
    }
    return out;
  }

  /** Native Crypto List → wire Crypto List. */
  public List<PathCryptoItem> toWireCryptoList(List<CryptoItem> items) {
    List<PathCryptoItem> out = new ArrayList<>(items.size());
    for (CryptoItem item : items) {
      out.add(
        PathCryptoItem
          .builder()
          .path(item.key().segments())
          .data(toWireTerminal(item.data()))
          .action(
            aws.cryptography.dbesdk.testserver.server.model.CryptoAction.from(
              item.action().name()
            )
          )
          .build()
      );
    }
    return out;
  }

  private static Terminal toNativeTerminal(StructuredDataTerminal wire) {
    return new Terminal(bytes(wire.getValue()), bytes(wire.getTypeId()));
  }

  private static StructuredDataTerminal toWireTerminal(Terminal terminal) {
    return StructuredDataTerminal
      .builder()
      .value(ByteBuffer.wrap(terminal.value()))
      .typeId(ByteBuffer.wrap(terminal.typeId()))
      .build();
  }

  private static byte[] bytes(ByteBuffer buffer) {
    byte[] out = new byte[buffer.remaining()];
    buffer.duplicate().get(out);
    return out;
  }
}
