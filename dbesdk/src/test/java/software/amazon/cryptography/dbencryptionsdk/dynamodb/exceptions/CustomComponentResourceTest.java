// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import org.junit.jupiter.api.Test;

// The component-failure tests compare resources with equals, so equality must tell two names apart.
class CustomComponentResourceTest {

  @Test
  void resourcesAreEqualExactlyWhenTheirNamesAre() {
    CustomComponentResource supplier = CustomComponentResource.of("com.example.TenantSupplier");

    assertEquals(CustomComponentResource.of("com.example.TenantSupplier"), supplier);
    assertEquals(
        CustomComponentResource.of("com.example.TenantSupplier").hashCode(), supplier.hashCode());
    assertNotEquals(CustomComponentResource.of("com.example.OtherSupplier"), supplier);
    assertNotEquals(KeyringResource.of("com.example.TenantSupplier"), supplier);
    assertEquals("com.example.TenantSupplier", supplier.name());
    assertEquals("CustomComponentResource(com.example.TenantSupplier)", supplier.toString());
  }

  @Test
  void aNullNameIsRejected() {
    assertEquals(
        "name",
        assertThrowsExactly(NullPointerException.class, () -> CustomComponentResource.of(null))
            .getMessage());
  }
}
