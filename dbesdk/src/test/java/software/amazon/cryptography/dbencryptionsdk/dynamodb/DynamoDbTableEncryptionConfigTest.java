// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import org.junit.jupiter.api.Test;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

class DynamoDbTableEncryptionConfigTest {

  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder().partitionKeyName("pk").build();

  // A missing required field is a configuration the caller built wrong, the same kind the
  // interceptor builder reports for missing tableConfigs.
  @Test
  void aMissingTableNameOrSchemaIsAnInvalidConfiguration() {
    InvalidConfigurationException noTable =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> DynamoDbTableEncryptionConfig.builder().schema(SCHEMA).build());
    assertEquals("Missing value for required field `tableName`", noTable.getMessage());

    InvalidConfigurationException noSchema =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> DynamoDbTableEncryptionConfig.builder().tableName("table").build());
    assertEquals("Missing value for required field `schema`", noSchema.getMessage());
  }
}
