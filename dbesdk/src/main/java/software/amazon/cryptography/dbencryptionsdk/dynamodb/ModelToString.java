// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

// Builds the model classes' toString in the SDK v2 form, ClassName(field=value, ...), and leaves
// out unset fields. It exists because the SDK's own software.amazon.awssdk.utils.ToString is
// @SdkProtectedApi.
final class ModelToString {

  private final StringBuilder result;
  private final int emptyLength;

  private ModelToString(String className) {
    this.result = new StringBuilder(className).append('(');
    this.emptyLength = result.length();
  }

  static ModelToString of(String className) {
    return new ModelToString(className);
  }

  ModelToString add(String field, Object value) {
    if (value != null) {
      result.append(field).append('=').append(value).append(", ");
    }
    return this;
  }

  // A customer-supplied component (keyring, CMM, key store, cache) is named by its class, never
  // through its own toString, which may print key material or other internals.
  ModelToString addComponent(String field, Object component) {
    if (component != null) {
      result.append(field).append('=').append(component.getClass().getName()).append(", ");
    }
    return this;
  }

  String build() {
    if (result.length() > emptyLength) {
      result.setLength(result.length() - 2);
    }
    return result.append(')').toString();
  }
}
