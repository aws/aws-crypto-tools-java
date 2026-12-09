// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.ArrayList;
import java.util.List;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.awssdk.core.retry.RetryUtils;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyStoreTableResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MalformedHeaderOrFooterException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.MissingEncryptionAttributesException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Resource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Service;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.internal.AwsErrors;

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

  // The MPL says only whether a failure is retryable, so the kind is read from what made it
  // retryable: a THROTTLING or NO_RESPONSE kind, then the first AWS SDK exception among the causes
  // and attempts, then each attempt of a failed decrypt-materials call.
  private static RetryKind retryKind(MaterialProvidersException failure) {
    if (!failure.isRetryable()) {
      return null;
    }
    if (failure.kind() == software.amazon.cryptography.materialproviders.exceptions.ErrorKind.THROTTLING) {
      return RetryKind.THROTTLING;
    }
    if (failure.kind() == software.amazon.cryptography.materialproviders.exceptions.ErrorKind.NO_RESPONSE) {
      return RetryKind.TRANSIENT;
    }
    SdkException firstSdkFailure = failure.findCause(SdkException.class).orElse(null);
    if (firstSdkFailure != null && AwsErrors.isRetryable(firstSdkFailure)) {
      return retryKind(firstSdkFailure);
    }
    if (failure instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException attempts) {
      for (Throwable attempt : attempts.failures()) {
        if (attempt instanceof MaterialProvidersException mpl && mpl.isRetryable()) {
          return retryKind(mpl);
        }
        if (attempt instanceof SdkException sdk && AwsErrors.isRetryable(sdk)) {
          return retryKind(sdk);
        }
      }
    }
    // Not reached while the checks above mirror the MPL's isRetryable(); it keeps retryKind()
    // non-null for every retryable failure if the MPL adds a reason.
    return RetryKind.TRANSIENT;
  }

  private static RetryKind retryKind(SdkException retryable) {
    if (RetryUtils.isThrottlingException(retryable)) {
      return RetryKind.THROTTLING;
    }
    return retryable instanceof SdkServiceException ? RetryKind.SERVER : RetryKind.TRANSIENT;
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

  /**
   * The order in which a kind decides for several failed attempts that are not retryable and do not
   * share one kind: the first kind in this list that any attempt has. A kind not listed comes after
   * every listed one, in the order tried. The order after {@code ACCESS_DENIED} is the native Rust
   * ESDK's, with {@code SECURITY_PROVIDER}, which the Rust ESDK doesn't have, after {@code
   * VERIFICATION_FAILED}; it can change in a minor release.
   */
  private static final List<ErrorKind> KIND_PRIORITY = List.of(
    ErrorKind.ACCESS_DENIED,
    ErrorKind.RESOURCE_NOT_FOUND,
    ErrorKind.THROTTLING,
    ErrorKind.NO_RESPONSE,
    ErrorKind.SERVICE,
    ErrorKind.INVALID_MATERIALS,
    ErrorKind.VERIFICATION_FAILED,
    ErrorKind.SECURITY_PROVIDER,
    ErrorKind.NO_MATCHING_DATA_KEY
  );

  // A failed decrypt-materials call reports every attempt behind it, nested ones in place. Each
  // becomes the DB-ESDK exception of its own kind; the attempt that decides the thrown exception's
  // kind is, in order: the only one; the first retryable one; the first, when all share a kind; the
  // first of the first kind in KIND_PRIORITY. The thrown exception takes that attempt's details,
  // cause and retry kind, so it is retryable exactly when an attempt is, and every attempt as
  // failures(). A caller's exception that wraps a retryable AWS SDK exception is not a retryable
  // attempt: only the caller knows what it means.
  // An attempt that is neither an MPL nor an AWS SDK exception is a caller's keyring failing on its
  // own: a CustomComponentException in failures(), and, when it decides, thrown unchanged, as it is
  // when a caller's materials manager throws it.
  private static DynamoDbEncryptionException decryptMaterialsFailure(
    StructuredEncryptionException failure,
    MaterialProvidersException attempts
  ) {
    List<Throwable> leaves = new ArrayList<>();
    // A NoMatchingDataKeyException with no failures at the top means the keyring tried nothing.
    if (!isEmptyAttempts(attempts)) {
      collectLeaves(attempts, leaves);
    }
    List<DynamoDbEncryptionException> converted = new ArrayList<>(leaves.size());
    for (Throwable leaf : leaves) {
      converted.add(attempt(leaf));
    }
    if (converted.isEmpty()) {
      return withSuppressed(NoMatchingDataKeyException.builder().message(failure.getMessage()).build(), failure);
    }
    int decidingIndex = deciding(converted);
    DynamoDbEncryptionException deciding = converted.get(decidingIndex);
    if (deciding instanceof CustomComponentException && leaves.get(decidingIndex) instanceof RuntimeException callersOwn) {
      throw callersOwn;
    }
    DynamoDbEncryptionException thrown = builderFor(deciding.kind())
      .message(failure.getMessage())
      .cause(deciding.getCause())
      .service(deciding.service().orElse(null))
      .resource(deciding.resource().orElse(null))
      .retryKind(deciding.retryKind().orElse(null))
      .failures(converted)
      .build();
    return withSuppressed(thrown, failure);
  }

  private static int deciding(List<DynamoDbEncryptionException> attempts) {
    for (int i = 0; i < attempts.size(); i++) {
      if (attempts.get(i).isRetryable()) {
        return i;
      }
    }
    // Attempts that share a kind need no check of their own: the order then picks the first of
    // them, as the first kind in the order that any attempt has, or falls back to it.
    for (ErrorKind kind : KIND_PRIORITY) {
      for (int i = 0; i < attempts.size(); i++) {
        if (attempts.get(i).kind() == kind) {
          return i;
        }
      }
    }
    return 0;
  }

  // One attempt as the DB-ESDK exception of its kind. An AWS SDK exception that a caller's keyring
  // let through is classified as the MPL classifies one from its own calls.
  private static DynamoDbEncryptionException attempt(Throwable leaf) {
    if (!(leaf instanceof MaterialProvidersException) && !(leaf instanceof SdkException)) {
      return CustomComponentException.builder().message(leaf.getMessage()).cause(leaf).build();
    }
    MaterialProvidersException mpl = leaf instanceof MaterialProvidersException own
      ? own
      : AwsErrors.from((SdkException) leaf, null, null);
    return sameKind(mpl)
      .message(mpl.getMessage())
      .cause(mpl)
      .service(service(mpl.service()))
      .resource(resource(mpl.resource()))
      .retryKind(retryKind(mpl))
      .build();
  }

  private static DynamoDbEncryptionException withSuppressed(
    DynamoDbEncryptionException thrown,
    StructuredEncryptionException failure
  ) {
    thrown.addSuppressed(failure);
    return thrown;
  }

  private static DynamoDbEncryptionException.Builder builderFor(ErrorKind kind) {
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

  // The DB-ESDK kind of an MPL failure, for one MPL call or for each keyring attempt.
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

  private static boolean isEmptyAttempts(MaterialProvidersException attempts) {
    return (
      attempts instanceof software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException none &&
      none.failures().isEmpty()
    );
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
}
