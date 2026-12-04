// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.ArrayList;
import java.util.List;
import javax.crypto.AEADBadTagException;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;

/**
 * Turns a StructuredEncryption failure, including the MPL failures StructuredEncryption reports,
 * into the DB-ESDK exception of the same kind, with the StructuredEncryption exception as the cause
 * and its details copied. A failed decrypt-materials call is classified by what its keyring attempts
 * report, which only this class reads, because it depends on how the native MPL reports them.
 */
public final class MplFailures {

  private MplFailures() {}

  /** The DB-ESDK exception for {@code failure}, which a StructuredEncryption operation threw. */
  public static DynamoDbEncryptionException fromStructuredEncryption(
    StructuredEncryptionException failure
  ) {
    if (
      failure instanceof software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.NoMatchingDataKeyException &&
      failure.getCause() instanceof MaterialProvidersException attempts
    ) {
      return decryptMaterialsFailure(failure, attempts);
    }
    DynamoDbEncryptionException.Builder builder = switch (failure) {
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.NoMatchingDataKeyException e -> NoMatchingDataKeyException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.ServiceException e -> ServiceException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.ThrottlingException e -> ThrottlingException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.AccessDeniedException e -> AccessDeniedException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.ResourceNotFoundException e -> ResourceNotFoundException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.NoResponseException e -> NoResponseException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.ValidationException e -> ValidationException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.InvalidMaterialsException e -> InvalidMaterialsException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.MalformedHeaderOrFooterException e -> MalformedHeaderOrFooterException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.SecurityProviderException e -> SecurityProviderException.builder();
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.VerificationFailedException e -> VerificationFailedException.builder();
      // The DB-ESDK has no mismatch kind; a reproduced context that disagrees with the stored one
      // is a verification failure.
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.EncryptionContextMismatchException e -> VerificationFailedException.builder();
      // InternalException, and any kind StructuredEncryption adds later.
      default -> InternalException.builder();
    };
    return builder
      .message(failure.getMessage())
      .cause(failure)
      .service(failure.service())
      .resource(failure.resource())
      .awsErrorCode(failure.awsErrorCode())
      .requestId(failure.requestId())
      .retryable(isRetryable(failure))
      .build();
  }

  /**
   * The DB-ESDK exception for {@code failure}, which an MPL call made directly by this library
   * threw, with {@code failure} as the cause and its details copied.
   */
  public static DynamoDbEncryptionException fromMpl(MaterialProvidersException failure) {
    return sameKind(failure)
      .message(failure.getMessage())
      .cause(failure)
      .service(failure.service())
      .resource(failure.resource())
      .awsErrorCode(failure.awsErrorCode())
      .requestId(failure.requestId())
      .retryable(failure.isRetryable())
      .build();
  }

  // StructuredEncryption keeps the MPL failure as its cause, and the MPL decides whether it, or
  // any keyring attempt behind it, is worth retrying.
  private static boolean isRetryable(StructuredEncryptionException failure) {
    return failure.getCause() instanceof MaterialProvidersException mpl && mpl.isRetryable();
  }

  // Every attempt in a decrypt-materials call, nested ones included, falls in one of these cases,
  // as the native MPL reports them today; the first case that any attempt is in decides:
  // - a data key failed to decrypt (CRYPTOGRAPHIC): VerificationFailedException, because a wrong
  //   key or a changed item is more actionable than any AWS failure next to it;
  // - AWS answered a call with an error (an AWS service exception among its causes):
  //   ServiceException, with the first such attempt's details;
  // - another failure, such as a branch key the key store doesn't have, missing AWS credentials, or
  //   a call AWS never answered: the DB-ESDK exception of that attempt's kind, with its details.
  //   An attempt that isn't an MPL exception is a caller's keyring failing on its own; it reaches
  //   the caller unchanged, as it does when a caller's materials manager throws it directly;
  // - the data key is for another key (no failures, or a VALIDATION failure with no cause and no
  //   service, which is how the raw keyrings report an encrypted data key for another key):
  //   NoMatchingDataKeyException.
  private static DynamoDbEncryptionException decryptMaterialsFailure(
    StructuredEncryptionException failure,
    MaterialProvidersException attempts
  ) {
    List<Throwable> leaves = new ArrayList<>();
    collectLeaves(attempts, leaves);
    Throwable awsFailure = null;
    Throwable otherFailure = null;
    for (Throwable leaf : leaves) {
      if (leaf instanceof CryptographicException) {
        return VerificationFailedException
          .builder()
          .message(failure.getMessage())
          .cause(failure)
          .retryable(attempts.isRetryable())
          .build();
      }
      if (isAwsFailure(leaf)) {
        if (awsFailure == null) {
          awsFailure = leaf;
        }
      } else if (otherFailure == null && !isForAnotherKey(leaf)) {
        otherFailure = leaf;
      }
    }
    if (awsFailure != null) {
      return serviceDetails(awsFailure)
        .message(failure.getMessage())
        .cause(failure)
        .retryable(attempts.isRetryable())
        .build();
    }
    if (otherFailure instanceof MaterialProvidersException other) {
      return sameKind(other)
        .message(failure.getMessage())
        .cause(failure)
        .service(other.service())
        .resource(other.resource())
        .awsErrorCode(other.awsErrorCode())
        .requestId(other.requestId())
        .retryable(attempts.isRetryable())
        .build();
    }
    if (otherFailure instanceof RuntimeException callersOwn) {
      throw callersOwn;
    }
    return NoMatchingDataKeyException
      .builder()
      .message(failure.getMessage())
      .cause(failure)
      .retryable(attempts.isRetryable())
      .build();
  }

  private static boolean isForAnotherKey(Throwable attempt) {
    if (attempt instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException) {
      return true;
    }
    return (
      attempt instanceof software.amazon.cryptography.materialproviders.exceptions.ValidationException validation &&
      validation.getCause() == null &&
      validation.service() == null
    );
  }

  // The DB-ESDK kind of an MPL failure. In a decrypt-materials call it is used only for an attempt
  // that is neither a failed decryption, an AWS failure, nor for another key, so the CRYPTOGRAPHIC
  // and NO_MATCHING_DATA_KEY arms are reached only from fromMpl. CRYPTOGRAPHIC is split as
  // StructuredEncryption splits it: a rejected AES-GCM tag is a failed check, anything else a
  // provider failure.
  private static DynamoDbEncryptionException.Builder sameKind(MaterialProvidersException attempt) {
    return switch (attempt.kind()) {
      case CRYPTOGRAPHIC -> attempt.findCause(AEADBadTagException.class).isPresent()
        ? VerificationFailedException.builder()
        : SecurityProviderException.builder();
      case NO_MATCHING_DATA_KEY -> NoMatchingDataKeyException.builder();
      case ACCESS_DENIED -> AccessDeniedException.builder();
      case RESOURCE_NOT_FOUND -> ResourceNotFoundException.builder();
      case THROTTLING -> ThrottlingException.builder();
      case DISPATCH -> NoResponseException.builder();
      case SERVICE, CONFLICT -> ServiceException.builder();
      case VALIDATION -> ValidationException.builder();
      case INVALID_MATERIALS -> InvalidMaterialsException.builder();
      case ENCRYPTION_CONTEXT_MISMATCH -> VerificationFailedException.builder();
      // INTERNAL, and any kind added to the MPL later.
      default -> InternalException.builder();
    };
  }

  private static void collectLeaves(Throwable failure, List<Throwable> leaves) {
    if (
      failure instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException attempts &&
      !attempts.failures().isEmpty()
    ) {
      for (Throwable attempt : attempts.failures()) {
        collectLeaves(attempt, leaves);
      }
      return;
    }
    leaves.add(failure);
  }

  // A keyring reports an error AWS answered with as an MPL exception caused by the AWS service
  // exception, and a custom keyring can let that exception through as it is. A client-side AWS SDK
  // failure (missing credentials, no answer) and an MPL exception that only names a service, such
  // as a branch key missing from the key store table, are not AWS answers.
  private static boolean isAwsFailure(Throwable failure) {
    if (failure instanceof MaterialProvidersException mpl) {
      return mpl.findCause(AwsServiceException.class).isPresent();
    }
    return failure instanceof AwsServiceException;
  }

  private static ServiceException.Builder serviceDetails(Throwable awsFailure) {
    ServiceException.Builder builder = ServiceException.builder();
    if (awsFailure instanceof MaterialProvidersException mpl) {
      return builder
        .service(mpl.service())
        .resource(mpl.resource())
        .awsErrorCode(mpl.awsErrorCode())
        .requestId(mpl.requestId());
    }
    if (awsFailure instanceof AwsServiceException aws) {
      return builder
        .awsErrorCode(aws.awsErrorDetails() == null ? null : aws.awsErrorDetails().errorCode())
        .requestId(aws.requestId());
    }
    return builder;
  }
}
