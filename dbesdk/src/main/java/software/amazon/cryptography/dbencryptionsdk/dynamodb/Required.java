// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;

// The checks the beacon configuration builders share, each failing with the configuration error
// a missing table name or schema gives.
final class Required {

  private Required() {}

  static <T> T value(T value, String field) {
    if (value == null) {
      throw InvalidConfigurationException
        .builder()
        .message("Missing value for required field `" + field + "`")
        .build();
    }
    return value;
  }

  static String nonEmpty(String value, String field) {
    if (value(value, field).isEmpty()) {
      throw InvalidConfigurationException
        .builder()
        .message("The value of `" + field + "` must not be empty")
        .build();
    }
    return value;
  }

  static <T extends Collection<?>> T nonEmpty(T values, String field) {
    if (value(values, field).isEmpty()) {
      throw InvalidConfigurationException
        .builder()
        .message("The list `" + field + "` must not be empty")
        .build();
    }
    return values;
  }

  // An optional list that was set must not be empty, as in Dafny's model, where every optional list
  // has a minimum length of one; an unset list means none.
  static <T> List<T> optionalList(List<T> values, String field) {
    return values == null ? Collections.emptyList() : nonEmpty(values, field);
  }
}
