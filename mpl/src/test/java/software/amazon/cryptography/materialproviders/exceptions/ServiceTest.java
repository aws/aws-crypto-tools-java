// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ServiceTest {

  @Test
  void printsTheNameAwsUsesAndKeepsItsConstantName() {
    assertEquals("AWS KMS", Service.KMS.toString());
    assertEquals("Amazon DynamoDB", Service.DYNAMODB.toString());
    assertEquals(Service.DYNAMODB, Service.valueOf("DYNAMODB"));
  }
}
