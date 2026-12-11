// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;

/** Not public API. Builders for a DB-ESDK exception whose kind is known only at run time. */
public final class ExceptionBuilders {

  private ExceptionBuilders() {}

  /** A builder for the exception class of {@code kind}. */
  public static DynamoDbEncryptionException.Builder forKind(ErrorKind kind) {
    return switch (kind) {
      case VALIDATION -> ValidationException.builder();
      case INVALID_CONFIGURATION -> InvalidConfigurationException.builder();
      case UNSUPPORTED_REQUEST -> UnsupportedRequestException.builder();
      case INVALID_ITEM -> InvalidItemException.builder();
      case MISSING_ENCRYPTION_ATTRIBUTES -> MissingEncryptionAttributesException.builder();
      case MALFORMED_HEADER_OR_FOOTER -> MalformedHeaderOrFooterException.builder();
      case VERIFICATION_FAILED -> VerificationFailedException.builder();
      case NO_MATCHING_DATA_KEY -> NoMatchingDataKeyException.builder();
      case INVALID_MATERIALS -> InvalidMaterialsException.builder();
      case ACCESS_DENIED -> AccessDeniedException.builder();
      case RESOURCE_NOT_FOUND -> ResourceNotFoundException.builder();
      case THROTTLING -> ThrottlingException.builder();
      case SERVICE -> ServiceException.builder();
      case NO_RESPONSE -> NoResponseException.builder();
      case CUSTOM_COMPONENT -> CustomComponentException.builder();
      case SECURITY_PROVIDER -> SecurityProviderException.builder();
      case INTERNAL -> InternalException.builder();
    };
  }

  /**
   * An exception of {@code failure}'s kind whose message starts with {@code context}, which says
   * where the failure happened, followed by {@code failure}'s message. {@code failure} is the
   * cause, and its service, resource, retry kind and failed attempts are kept. A {@link
   * CustomComponentException}'s cause stays the caller's own exception, which is what a caller
   * who catches one reads from {@code getCause()}. A {@link NoMatchingDataKeyException} keeps its
   * encrypted data keys.
   */
  public static DynamoDbEncryptionException located(
    DynamoDbEncryptionException failure,
    String context
  ) {
    DynamoDbEncryptionException.Builder builder = failure instanceof NoMatchingDataKeyException noMatch
      ? NoMatchingDataKeyException.builder().encryptedDataKeys(noMatch.encryptedDataKeys())
      : forKind(failure.kind());
    return builder
      .message(context + failure.getMessage())
      .cause(failure instanceof CustomComponentException ? failure.getCause() : failure)
      .service(failure.service().orElse(null))
      .resource(failure.resource().orElse(null))
      .retryKind(failure.retryKind().orElse(null))
      .failures(failure.failures())
      .build();
  }
}
