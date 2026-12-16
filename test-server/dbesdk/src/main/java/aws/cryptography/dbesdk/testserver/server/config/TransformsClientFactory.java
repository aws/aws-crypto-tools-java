// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.config;

import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.registry.NativeTransformsClient;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClient;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;

/**
 * Builds a {@link NativeTransformsClient} over the native (non-Dafny)
 * {@link DynamoDbEncryptionTransforms}, through its public builder. Each modeled
 * {@link DBEClientConfig} becomes a public table configuration by
 * {@link ItemEncryptorFactory#tableConfig}, beacons included, so a transforms client and an
 * item-encryptor client built from the same config apply the same settings.
 */
public final class TransformsClientFactory {

  private final ItemEncryptorFactory materials;

  public TransformsClientFactory(ItemEncryptorFactory materials) {
    this.materials = materials;
  }

  /**
   * Build a transforms client bound to one or more tables, keyed by physical
   * table name.
   *
   * @throws RuntimeException if a real client cannot be constructed; the caller
   *     maps this to a {@code GenericServerError}.
   */
  public TransformsClient create(Map<String, DBEClientConfig> tables) {
    List<DynamoDbTableEncryptionConfig> tableConfigs = new ArrayList<>(tables.size());
    tables.forEach((tableName, config) -> tableConfigs.add(materials.tableConfig(tableName, config)));
    return new NativeTransformsClient(
      DynamoDbEncryptionTransforms.builder().tableConfigs(tableConfigs).build()
    );
  }
}
