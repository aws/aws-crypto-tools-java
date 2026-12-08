// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

/**
 * The kind of a failed DB-ESDK operation, which {@link DynamoDbEncryptionException#kind()}
 * returns. Each kind has exactly one exception class. {@link InvalidConfigurationException},
 * {@link UnsupportedRequestException} and {@link InvalidItemException} extend {@link
 * ValidationException}, so {@code instanceof ValidationException} matches four kinds, while
 * {@code kind() == VALIDATION} matches only an exception of that class.
 *
 * <p>A later release can add kinds, so a {@code switch} over a kind needs a {@code default}
 * branch.
 */
public enum ErrorKind {
  /** {@link ValidationException}: the input is invalid. */
  VALIDATION,
  /** {@link InvalidConfigurationException}: a configuration that the caller built is invalid. */
  INVALID_CONFIGURATION,
  /** {@link UnsupportedRequestException}: the DB-ESDK cannot rewrite a DynamoDB request. */
  UNSUPPORTED_REQUEST,
  /** {@link InvalidItemException}: the content of one item is invalid. */
  INVALID_ITEM,
  /** {@link MissingEncryptionAttributesException}: a stored item has no encryption attributes. */
  MISSING_ENCRYPTION_ATTRIBUTES,
  /** {@link MalformedHeaderOrFooterException}: a stored item's header or footer can't be read. */
  MALFORMED_HEADER_OR_FOOTER,
  /** {@link VerificationFailedException}: a stored item or its data key failed verification. */
  VERIFICATION_FAILED,
  /** {@link NoMatchingDataKeyException}: no encrypted data key is for the keyring's keys. */
  NO_MATCHING_DATA_KEY,
  /** {@link InvalidMaterialsException}: a keyring or materials manager returned bad materials. */
  INVALID_MATERIALS,
  /** {@link AccessDeniedException}: AWS denied a call. */
  ACCESS_DENIED,
  /** {@link ResourceNotFoundException}: a KMS key, branch key or table doesn't exist. */
  RESOURCE_NOT_FOUND,
  /** {@link ThrottlingException}: a service or component asked the caller to slow down. */
  THROTTLING,
  /** {@link ServiceException}: AWS answered with another error. */
  SERVICE,
  /** {@link NoResponseException}: an AWS call got no answer. */
  NO_RESPONSE,
  /** {@link CustomComponentException}: a component that the caller implemented failed. */
  CUSTOM_COMPONENT,
  /** {@link SecurityProviderException}: the JVM could not run a cryptographic operation. */
  SECURITY_PROVIDER,
  /** {@link InternalException}: a bug in the DB-ESDK, or a failure it does not recognize. */
  INTERNAL,
}
