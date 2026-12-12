// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.ArrayList;
import java.util.List;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ErrorKind;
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
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.ExceptionBuilders;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal.mpl.MplCryptographicFailures;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.internal.AwsErrors;

/**
 * Turns a StructuredEncryption failure, including the MPL failures StructuredEncryption reports,
 * into the DB-ESDK exception of the same kind, with the StructuredEncryption exception as the cause
 * and its details copied into the DB-ESDK's own {@link Service}, {@link Resource} and {@link
 * RetryKind} types. A failed decrypt-materials call is classified by what its keyring attempts
 * report, which only this class reads, because it depends on how the native MPL reports them. An
 * exception from a component the caller implemented is converted by the same rules ({@link
 * CallerComponents}).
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
    // A caller's component under an MPL keyring or materials manager, which pass its exceptions
    // through, threw the MPL's exception for its own failure. That exception, not
    // StructuredEncryption's, is the cause, so the caller reads their own exception from getCause().
    if (
      failure instanceof software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.CustomComponentException &&
      failure.getCause() != null
    ) {
      return fromComponent(failure.getCause(), null);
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
      // Without a cause, StructuredEncryption's exception is all there is to keep.
      case software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.CustomComponentException e -> CustomComponentException.builder();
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
   * As {@link #fromStructuredEncryption}, for the decrypt of one item whose header is {@code
   * header}: a {@link NoMatchingDataKeyException} also describes the item's encrypted data keys, so
   * the caller can tell which keys the item needs. When the header doesn't describe them, the
   * failure is returned without them; describing never replaces the decrypt failure.
   */
  public static DynamoDbEncryptionException fromItemDecrypt(StructuredEncryptionException failure, byte[] header) {
    DynamoDbEncryptionException converted = fromStructuredEncryption(failure);
    if (!(converted instanceof NoMatchingDataKeyException noMatch)) {
      return converted;
    }
    List<EncryptedDataKeyDescription> encryptedDataKeys;
    try {
      encryptedDataKeys = EncryptedDataKeyDescription.fromHeader(header);
    } catch (DynamoDbEncryptionException undescribable) {
      return converted;
    }
    NoMatchingDataKeyException described = NoMatchingDataKeyException
      .builder()
      .message(noMatch.getMessage())
      .cause(noMatch.getCause())
      .service(noMatch.service().orElse(null))
      .resource(noMatch.resource().orElse(null))
      .retryKind(noMatch.retryKind().orElse(null))
      .failures(noMatch.failures())
      .encryptedDataKeys(encryptedDataKeys)
      .build();
    described.setStackTrace(noMatch.getStackTrace());
    return described;
  }

  /**
   * The DB-ESDK exception for {@code failure}, which an MPL call made directly by this library
   * threw, with {@code failure} as the cause and its details copied.
   */
  public static DynamoDbEncryptionException fromMpl(MaterialProvidersException failure) {
    return sameKind(failure)
      .message(failure.getMessage())
      .cause(failure)
      .service(service(failure.service().orElse(null)))
      .resource(resource(failure.resource().orElse(null)))
      .retryKind(retryKind(failure))
      .build();
  }

  // StructuredEncryption keeps the MPL failure as its cause, and the MPL decides whether it, or any
  // keyring attempt behind it, is worth retrying.
  private static RetryKind retryKind(StructuredEncryptionException failure) {
    MaterialProvidersException mpl = mplBelow(failure);
    return mpl == null ? null : retryKind(mpl);
  }

  // The MPL exception a StructuredEncryption exception was converted from, or null when
  // StructuredEncryption detected the failure itself.
  private static MaterialProvidersException mplBelow(StructuredEncryptionException failure) {
    return failure.getCause() instanceof MaterialProvidersException mpl ? mpl : null;
  }

  // The MPL fixes each failure's retry kind, including a failed decrypt-materials call's from its
  // keyring attempts; the DB-ESDK's constants mean the same.
  private static RetryKind retryKind(MaterialProvidersException failure) {
    return failure.retryKind().map(MplFailures::retryKind).orElse(null);
  }

  private static RetryKind retryKind(software.amazon.cryptography.materialproviders.exceptions.RetryKind mpl) {
    return switch (mpl) {
      case THROTTLING -> RetryKind.THROTTLING;
      case TRANSIENT -> RetryKind.TRANSIENT;
      case SERVER -> RetryKind.SERVER;
      // A kind added to the MPL later: still retryable.
      default -> RetryKind.TRANSIENT;
    };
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
   * every listed one, in the order tried. It is the native Rust MPL's {@code AGGREGATE_PRIORITY}
   * (aws-crypto-tools-rust {@code mpl/src/error.rs:370-380} at ffed590e), with
   * {@code SECURITY_PROVIDER}, which the Rust MPL doesn't have, after {@code VERIFICATION_FAILED}.
   * It can change in a minor release.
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

  // A failed decrypt-materials call reports every attempt behind it, nested ones in place, and each
  // becomes the DB-ESDK exception of its own kind in failures(). The deciding attempt is, in order:
  // the only one; the first retryable one; the first, when all share a kind; the first of the first
  // kind in KIND_PRIORITY. The thrown exception has the deciding attempt's kind and retry kind, so
  // it is retryable exactly when an attempt is; DynamoDbEncryptionException reads its other
  // details from failures(). Its cause, except as below, is the StructuredEncryption exception,
  // whose cause is the MPL exception: a single attempt is that exception's cause, several are its suppressed
  // exceptions.
  //
  // A caller's exception that wraps a retryable AWS SDK exception is not a retryable attempt,
  // because only the caller knows what it means. An attempt that is neither an MPL nor an AWS SDK
  // exception is a caller's keyring failing on its own: a CustomComponentException in failures(),
  // and the kind thrown when it decides, with that exception as the cause.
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
      return NoMatchingDataKeyException.builder().message(failure.getMessage()).cause(failure).build();
    }
    DynamoDbEncryptionException deciding = converted.get(deciding(converted));
    // A CustomComponentException's cause is the caller's own exception, however many libraries
    // were in between, so a caller who catches it reads their exception from getCause().
    Throwable cause = deciding instanceof CustomComponentException ? deciding.getCause() : failure;
    return ExceptionBuilders.forKind(deciding.kind())
      .message(failure.getMessage())
      .cause(cause)
      .retryKind(deciding.retryKind().orElse(null))
      .failures(converted)
      .build();
  }

  private static int deciding(List<DynamoDbEncryptionException> attempts) {
    for (int i = 0; i < attempts.size(); i++) {
      if (attempts.get(i).retryable()) {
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

  // One attempt as the DB-ESDK exception of its kind. An attempt that is already a DB-ESDK
  // exception came from a caller's component the DB-ESDK calls, such as an item branch key ID
  // supplier under a multi keyring, and was converted there.
  private static DynamoDbEncryptionException attempt(Throwable leaf) {
    return leaf instanceof DynamoDbEncryptionException converted ? converted : fromComponent(leaf, null);
  }

  /**
   * The DB-ESDK exception for {@code failure}, which a component the caller implemented threw,
   * with {@code failure} as the cause: the same kind for an MPL exception; for an AWS SDK
   * exception, the kind the MPL gives that AWS error in its own calls; otherwise a {@link
   * CustomComponentException}. Its resource is the MPL exception's when it names one, because that
   * is more specific than the component, and else {@code component}. A DB-ESDK exception is
   * returned unchanged.
   */
  static DynamoDbEncryptionException fromCallersComponent(RuntimeException failure, Resource component) {
    return failure instanceof DynamoDbEncryptionException converted ? converted : fromComponent(failure, component);
  }

  private static DynamoDbEncryptionException fromComponent(Throwable failure, Resource component) {
    if (!(failure instanceof MaterialProvidersException) && !(failure instanceof SdkException)) {
      return CustomComponentException.builder().message(failure.getMessage()).cause(failure).resource(component).build();
    }
    MaterialProvidersException mpl = failure instanceof MaterialProvidersException own
      ? own
      : AwsErrors.from((SdkException) failure, null, null);
    Resource own = resource(mpl.resource().orElse(null));
    return sameKind(mpl)
      .message(failure.getMessage())
      .cause(failure)
      .service(service(mpl.service().orElse(null)))
      .resource(own != null ? own : component)
      .retryKind(retryKind(mpl))
      .build();
  }

  // The DB-ESDK kind of an MPL failure, for one MPL call or for each keyring attempt.
  private static DynamoDbEncryptionException.Builder sameKind(MaterialProvidersException attempt) {
    return switch (attempt.kind()) {
      // One MPL kind for a failed check and for a provider that can't run an operation.
      case CRYPTOGRAPHIC -> MplCryptographicFailures.isFailedCheck((CryptographicException) attempt)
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
      // A caller's component threw the MPL's exception for its own failure.
      case CUSTOM_COMPONENT -> CustomComponentException.builder();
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
