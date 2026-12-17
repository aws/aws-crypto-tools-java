// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class PartiqlStatementTest {

  // Dafny's table name check is the DynamoDB TableName length bound only (3 to 255 characters,
  // ComAmazonawsDynamodbTypes.dfy IsValid_TableName), so a token with other characters is still
  // a table name; the caller then finds no configuration for it and passes the statement through.
  @Test
  void aTableNameIsCheckedForLengthOnly() {
    assertEquals("foo)", PartiqlStatement.tableFromStatement("EXISTS(SELECT * FROM foo)"));
    assertEquals("my table", PartiqlStatement.tableFromStatement("SELECT * FROM \"my table\""));
    assertNull(PartiqlStatement.tableFromStatement("SELECT * FROM ab"));
  }
}
