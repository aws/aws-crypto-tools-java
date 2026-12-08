// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.ArrayList;
import java.util.List;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyStoreTableResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Resource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.exceptions.ErrorKind;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;

/**
 * Turns a StructuredEncryption failure, including the MPL failures StructuredEncryption reports,
 * into the DB-ESDK exception of the same kind, with the StructuredEncryption exception suppressed,
 * its cause (the AWS SDK, JCE or caller's exception, or none) as the cause, and its details copied
 * into the DB-ESDK's own {@link Service}, {@link Resource} and {@link RetryKind} types. A failed
 * decrypt-materials call is classified by what its keyring attempts report, which only this class
 * reads, because it depends on how the native MPL reports them; the deciding attempt's cause is
 * the cause.
 */
public final class MplFailures {

  private MplFailures() {}

  /** The DB-ESDK exception for {@code failure}, which a StructuredEncryption operation threw. */
  public static DynamoDbEncryptionException fromStructuredEncryption(
    StructuredEncryptionException failure
  ) {
    if (
      failure instanceof software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.NoMatchingDataKeyException &&
      mplBelow(failure) instanceof MaterialProvidersException attempts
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
      .service(service(failure.service()))
      .resource(resource(failure.resource()))
      .retryKind(retryKind(failure))
      .build();
  }

  /**
   * The DB-ESDK exception for {@code failure}, which an MPL call made directly by this library
   * threw, with {@code failure} suppressed, its cause as the cause, and its details copied.
   */
  public static DynamoDbEncryptionException fromMpl(MaterialProvidersException failure) {
    return sameKind(failure)
      .message(failure.getMessage())
      .cause(failure)
      .service(service(failure.service()))
      .resource(resource(failure.resource()))
      .retryKind(retryKind(failure))
      .build();
  }

  // StructuredEncryption keeps the MPL failure as a suppressed exception, and the MPL decides
  // whether it, or any keyring attempt behind it, is worth retrying.
  private static RetryKind retryKind(StructuredEncryptionException failure) {
    MaterialProvidersException mpl = mplBelow(failure);
    return mpl == null ? null : retryKind(mpl);
  }

  // The MPL exception a StructuredEncryption exception was converted from, or null when
  // StructuredEncryption detected the failure itself.
  private static MaterialProvidersException mplBelow(StructuredEncryptionException failure) {
    for (Throwable suppressed : failure.getSuppressed()) {
      if (suppressed instanceof MaterialProvidersException mpl) {
        return mpl;
      }
    }
    return null;
  }

  // The deciding attempt's outside exception is the cause; the StructuredEncryption exception, with
  // every attempt behind it, is suppressed.
  private static DynamoDbEncryptionException decidedBy(
    DynamoDbEncryptionException.Builder builder,
    Throwable attempt,
    StructuredEncryptionException failure
  ) {
    DynamoDbEncryptionException thrown = builder.cause(attempt.getCause()).build();
    thrown.addSuppressed(failure);
    return thrown;
  }

  // The MPL says only whether a failure is retryable, so the kind is read from what made it
  // retryable, checked in the order MaterialProvidersException.isRetryable() and
  // NoMatchingDataKeyException.isRetryable() check: the MPL kind, then the first AWS SDK exception
  // among the causes and attempts, then each attempt of a failed decrypt-materials call.
  private static RetryKind retryKind(MaterialProvidersException failure) {
    if (!failure.isRetryable()) {
      return null;
    }
    if (failure.kind() == ErrorKind.THROTTLING) {
      return RetryKind.THROTTLING;
    }
    if (failure.kind() == ErrorKind.NO_RESPONSE) {
      return RetryKind.TRANSIENT;
    }
    SdkException firstSdkFailure = failure.findCause(SdkException.class).orElse(null);
    if (firstSdkFailure != null && firstSdkFailure.retryable()) {
      return retryKind(firstSdkFailure);
    }
    if (failure instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException attempts) {
      for (Throwable attempt : attempts.failures()) {
        if (attempt instanceof MaterialProvidersException mpl && mpl.isRetryable()) {
          return retryKind(mpl);
        }
        if (attempt instanceof SdkException sdk && sdk.retryable()) {
          return retryKind(sdk);
        }
      }
    }
    // Not reached while the checks above mirror the MPL's isRetryable(); it keeps retryKind()
    // non-null for every retryable failure if the MPL adds a reason.
    return RetryKind.TRANSIENT;
  }

  private static RetryKind retryKind(SdkException retryable) {
    if (retryable instanceof SdkServiceException answered) {
      return answered.isThrottlingException() ? RetryKind.THROTTLING : RetryKind.SERVER;
    }
    return RetryKind.TRANSIENT;
  }

  private static Service service(software.amazon.cryptography.materialproviders.exceptions.Service mpl) {
    if (mpl == null) {
      return null;
    }
    return switch (mpl) {
      case KMS -> Service.KMS;
      case DYNAMODB -> Service.DYNAMODB;
    };
  }

  // The MPL's Resource has exactly these four subclasses, so only a null resource returns null.
  // The compiler can't see that: the MPL targets Java 8, so Resource isn't declared sealed.
  private static Resource resource(software.amazon.cryptography.materialproviders.exceptions.Resource mpl) {
    if (mpl instanceof software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource key) {
      return KmsKeyResource.of(key.keyId());
    }
    if (mpl instanceof software.amazon.cryptography.materialproviders.exceptions.BranchKeyResource key) {
      return BranchKeyResource.of(key.id());
    }
    if (mpl instanceof software.amazon.cryptography.materialproviders.exceptions.KeyStoreTableResource table) {
      return KeyStoreTableResource.of(table.name());
    }
    if (mpl instanceof software.amazon.cryptography.materialproviders.exceptions.KeyringResource keyring) {
      return KeyringResource.of(keyring.name());
    }
    return null;
  }

  // Every attempt in a decrypt-materials call, nested ones included, falls in one of these cases,
  // as the native MPL reports them today; the first case that any attempt is in decides:
  // - a data key failed to decrypt (VERIFICATION_FAILED), or the providers couldn't run the
  //   decryption (SECURITY_PROVIDER): VerificationFailedException, because a wrong key, a changed
  //   item or a broken provider setup is more actionable than any AWS failure next to it;
  // - AWS answered a call with an error (an AWS service exception among its causes):
  //   ServiceException, with the first such attempt's details;
  // - another failure, such as a branch key the key store doesn't have, missing AWS credentials, or
  //   a call AWS never answered: the DB-ESDK exception of that attempt's kind, with its details.
  //   An attempt that isn't an MPL exception is a caller's keyring failing on its own; it reaches
  //   the caller unchanged, as it does when a caller's materials manager throws it directly;
  // - the data key is for another key (a NO_MATCHING_DATA_KEY with no failures, or an
  //   INCORRECT_DATA_KEY, which is how the raw keyrings report each encrypted data key for another
  //   key): NoMatchingDataKeyException. A malformed encrypted data key under the keyring's own key
  //   is a VALIDATION failure, so it is the case above.
  private static DynamoDbEncryptionException decryptMaterialsFailure(
    StructuredEncryptionException failure,
    MaterialProvidersException attempts
  ) {
    List<Throwable> leaves = new ArrayList<>();
    collectLeaves(attempts, leaves);
    Throwable awsFailure = null;
    Throwable otherFailure = null;
    for (Throwable leaf : leaves) {
      if (
        leaf instanceof software.amazon.cryptography.materialproviders.exceptions.VerificationFailedException ||
        leaf instanceof software.amazon.cryptography.materialproviders.exceptions.SecurityProviderException
      ) {
        return decidedBy(
          VerificationFailedException.builder().message(failure.getMessage()).retryKind(retryKind(attempts)),
          leaf,
          failure
        );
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
      // The AWS SDK exception is the cause, so errorCode() and requestId() read the deciding
      // attempt's; the StructuredEncryption exception, with every attempt behind it, is suppressed.
      ServiceException thrown = serviceDetails(awsFailure)
        .message(failure.getMessage())
        .cause(awsAnswer(awsFailure))
        .retryKind(retryKind(attempts))
        .build();
      thrown.addSuppressed(failure);
      return thrown;
    }
    if (otherFailure instanceof MaterialProvidersException other) {
      return decidedBy(
        sameKind(other)
          .message(failure.getMessage())
          .service(service(other.service()))
          .resource(resource(other.resource()))
          .retryKind(retryKind(attempts)),
        other,
        failure
      );
    }
    if (otherFailure instanceof RuntimeException callersOwn) {
      throw callersOwn;
    }
    return NoMatchingDataKeyException
      .builder()
      .message(failure.getMessage())
      .cause(failure)
      .retryKind(retryKind(attempts))
      .build();
  }

  private static boolean isForAnotherKey(Throwable attempt) {
    return (
      attempt instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException ||
      attempt instanceof software.amazon.cryptography.materialproviders.exceptions.IncorrectDataKeyException
    );
  }

  // The DB-ESDK kind of an MPL failure. In a decrypt-materials call it is used only for an attempt
  // that is neither a failed decryption, an AWS failure, nor for another key, so the
  // VERIFICATION_FAILED, SECURITY_PROVIDER, NO_MATCHING_DATA_KEY and INCORRECT_DATA_KEY arms are
  // reached only from fromMpl.
  private static DynamoDbEncryptionException.Builder sameKind(MaterialProvidersException attempt) {
    return switch (attempt.kind()) {
      case VERIFICATION_FAILED -> VerificationFailedException.builder();
      case SECURITY_PROVIDER -> SecurityProviderException.builder();
      case NO_MATCHING_DATA_KEY, INCORRECT_DATA_KEY -> NoMatchingDataKeyException.builder();
      case ACCESS_DENIED -> AccessDeniedException.builder();
      case RESOURCE_NOT_FOUND -> ResourceNotFoundException.builder();
      case THROTTLING -> ThrottlingException.builder();
      case NO_RESPONSE -> NoResponseException.builder();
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
      return builder.service(service(mpl.service())).resource(resource(mpl.resource()));
    }
    return builder;
  }

  // isAwsFailure(awsFailure) holds, so the attempt is the AWS SDK exception or has one as a cause.
  private static AwsServiceException awsAnswer(Throwable awsFailure) {
    if (awsFailure instanceof MaterialProvidersException mpl) {
      return mpl.findCause(AwsServiceException.class).orElseThrow();
    }
    return (AwsServiceException) awsFailure;
  }
}
