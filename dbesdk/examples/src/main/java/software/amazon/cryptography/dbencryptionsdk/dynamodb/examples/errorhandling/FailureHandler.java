// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.examples.errorhandling;

import java.util.Optional;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.EncryptedDataKeyDescription;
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
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;

/**
 * A reference for handling any exception that a DB-ESDK operation throws, deciding from coarse to
 * fine. Copy {@link #handle} into your application and adapt each branch to what your application
 * does about that failure.
 *
 * <h2>How the exceptions are organized</h2>
 *
 * <p>Every failure of a DB-ESDK operation is a {@link DynamoDbEncryptionException}, an unchecked
 * exception. That includes failures in AWS KMS, in the key store, in one of the library's keyrings,
 * and in a keyring, branch key ID supplier or other component that you implemented. Reads and
 * writes throw the same exceptions.
 *
 * <p>Each kind of failure is one subclass of {@link DynamoDbEncryptionException}, and every
 * subclass is {@code final} except {@link ValidationException}. Each subclass also has its own
 * {@link ErrorKind}, which {@code kind()} returns, so you can test the class, as {@link #handle}
 * does, or switch on the kind, as {@link #handleByKind} does. A {@code switch} over {@code kind()}
 * needs a {@code default} branch, because a later release can add kinds.
 *
 * <p>Invalid input is a {@link ValidationException}, and three subclasses say where the input came
 * from:
 *
 * <ul>
 *   <li>{@link InvalidConfigurationException}: a configuration that you built, such as a schema, a
 *       table configuration or a beacon configuration.
 *   <li>{@link UnsupportedRequestException}: a DynamoDB request that the DB-ESDK cannot rewrite for
 *       an encrypted table.
 *   <li>{@link InvalidItemException}: the content of one item.
 * </ul>
 *
 * <p>{@code catch (ValidationException e)} catches all three. To handle one of them separately,
 * catch it first.
 *
 * <p>A failure in a library that the DB-ESDK calls is reported as the DB-ESDK exception of the same
 * kind. The Material Providers Library (MPL) and StructuredEncryption have exception classes with
 * the same simple names, such as {@code ThrottlingException}, in their own packages. Those classes
 * are not DB-ESDK exceptions, and a DB-ESDK operation never throws them, so catch only the classes
 * in the DB-ESDK's {@code exceptions} package.
 *
 * <p>Each library sets the exception that it caught as the cause of its own, as the AWS SDK does,
 * so the cause chain goes all the way down to the exception where the failure started, and a
 * logged stack trace shows every level. For example, AWS KMS denying access while an item is
 * decrypted arrives as:
 *
 * <pre>
 * DB-ESDK AccessDeniedException          what you catch, with every detail copied to its accessors
 *   caused by: a StructuredEncryption exception
 *     caused by: an MPL exception
 *       caused by: KmsException          what AWS returned
 * </pre>
 *
 * <p>Read the cause chain only in logs. The details that you act on are accessors on the exception
 * that you catch. To reach one exception in the chain in code, such as the exception that your own
 * component threw, call {@code findCause} with its class.
 *
 * <p>When an item is decrypted, the keyring can try several encrypted data keys, and a multi
 * keyring several keyrings. When every attempt fails, the DB-ESDK throws one exception. If one
 * attempt failed, it has that attempt's kind. If several failed and any of them is retryable, it
 * has the kind of the first retryable attempt, so {@code retryable()} is true. If they all failed
 * with the same kind, it has that kind. Otherwise, catch {@link DynamoDbEncryptionException} and
 * read {@code failures()}, which returns every failed attempt, in the order tried, each as a
 * DB-ESDK exception of its own kind. For several attempts, {@code service()}, {@code resource()},
 * {@code errorCode()} and {@code requestId()} return a value only when every attempt has the same
 * one.
 *
 * <h2>Deciding what to do</h2>
 *
 * <p>Decide what to do from the exception's class or kind and its accessors, never from its
 * message, which can change in any release. The accessors return an empty {@code Optional} when a
 * detail does not apply:
 *
 * <ol>
 *   <li>{@code retryable()}: whether retrying later can help. The AWS SDK clients have already
 *       retried, so retry at a higher level, with backoff.
 *   <li>The exception's class, or {@code kind()}: what went wrong.
 *   <li>{@code service()} and {@code resource()}: which AWS service and which resource (KMS key,
 *       branch key, key store table) to look at.
 *   <li>{@code errorCode()} and {@code requestId()}: AWS's own error code and the request ID that
 *       AWS Support asks for.
 * </ol>
 *
 * <p>One kind of failure is not a DB-ESDK exception and reaches you unchanged: DynamoDB's answer
 * to your own request, such as a failed condition, which is the AWS SDK's {@code
 * DynamoDbException}. {@code awsservice.ConditionalWriteFailureExample} shows it.
 *
 * <p>The examples for each kind of failure are in the subpackages of this package, one per
 * category: {@code configuration}, {@code requestanditem}, {@code storeditem}, {@code
 * searchableencryption}, {@code customcomponent} and {@code awsservice}.
 */
public final class FailureHandler {

  private FailureHandler() {}

  /** What to do about a failed DB-ESDK operation, deciding from coarse to fine. */
  public static void handle(DynamoDbEncryptionException exception) {
    // One check covers throttling, timeouts and server errors, whatever their kind.
    if (exception.retryable()) {
      // retryKind() says why: throttling, a transient failure, or a server error.
      String retryKind = exception
        .retryKind()
        .map(RetryKind::name)
        .orElse("retryable");
      System.err.println(
        "Retry later with backoff (" +
        retryKind +
        "): " +
        exception.getMessage()
      );
      return;
    }
    // Each kind of failure has its own exception class, so test the class.
    if (exception instanceof AccessDeniedException accessDenied) {
      handleAccessDenied(accessDenied);
    } else if (
      exception instanceof ResourceNotFoundException resourceNotFound
    ) {
      handleResourceNotFound(resourceNotFound);
    } else if (exception instanceof InvalidItemException) {
      // An InvalidItemException is also a ValidationException, so this test comes first.
      System.err.println(
        "Fix or skip this item; other items can still succeed: " +
        exception.getMessage()
      );
    } else if (exception instanceof ValidationException) {
      System.err.println(
        "Fix the configuration or the request: " + exception.getMessage()
      );
    } else if (exception instanceof VerificationFailedException) {
      System.err.println(
        "The item failed verification: it was changed, or the keyring has the wrong key under " +
        "the item's key name. Do not trust its contents: " +
        exception.getMessage()
      );
    } else if (exception instanceof MalformedHeaderOrFooterException) {
      System.err.println(
        "The item's aws_dbe_head or aws_dbe_foot attribute cannot be read: the item is corrupt " +
        "or was changed. Do not trust its contents: " +
        exception.getMessage()
      );
    } else if (exception instanceof MissingEncryptionAttributesException) {
      System.err.println(
        "The DB-ESDK did not write this item. Allow plaintext reads while you move the table " +
        "to encrypted items; otherwise do not trust it: " +
        exception.getMessage()
      );
    } else if (exception instanceof SecurityProviderException) {
      System.err.println(
        "The JVM could not run a cryptographic operation. Check its java.security.Provider " +
        "setup, for example a FIPS-only provider list: " +
        exception.getMessage()
      );
    } else if (
      exception instanceof NoMatchingDataKeyException noMatchingDataKey
    ) {
      handleNoMatchingDataKey(noMatchingDataKey);
    } else if (exception instanceof InvalidMaterialsException) {
      System.err.println(
        "A keyring or cryptographic materials manager, often a custom one, returned materials " +
        "that cannot be used: " +
        exception.getMessage()
      );
    } else if (exception instanceof ServiceException serviceException) {
      handleServiceException(serviceException);
    } else if (exception instanceof NoResponseException) {
      // Retryable no-response failures were handled above. One that is not retryable is usually
      // a call that ran out of its total time (ApiCallTimeoutException).
      System.err.println(
        "AWS did not respond in time. Check the network and the client's API call timeout: " +
        exception.getMessage()
      );
    } else if (exception instanceof CustomComponentException) {
      // To act on the exception that your own component threw, call findCause with its class, as
      // customcomponent.CustomBranchKeyIdSupplierErrorsExample does.
      System.err.println(
        "A component you implemented failed: " + exception.getMessage()
      );
    } else if (exception instanceof InternalException) {
      System.err.println(
        "A bug in the DB-ESDK, or a failure it does not recognize; report it with this message: " +
        exception.getMessage()
      );
    } else {
      // Later releases can add exception classes, so handle the rest here.
      System.err.println(
        "Failed (" +
        exception.getClass().getName() +
        "): " +
        exception.getMessage()
      );
    }
  }

  private static void handleAccessDenied(AccessDeniedException exception) {
    if (exception.isCredentials()) {
      System.err.println("The AWS credentials are expired or invalid");
      return;
    }
    Resource resource = exception.resource().orElse(null);
    if (resource instanceof KmsKeyResource kmsKey) {
      System.err.println(
        "Grant this application access to the KMS key " + kmsKey.keyId()
      );
    } else if (resource instanceof KeyStoreTableResource keyStoreTable) {
      System.err.println(
        "Grant this application access to the key store table " +
        keyStoreTable.name()
      );
    } else {
      String service = exception.service().map(Service::name).orElse("AWS");
      System.err.println(service + " denied access: " + exception.getMessage());
    }
  }

  private static void handleResourceNotFound(
    ResourceNotFoundException exception
  ) {
    Resource resource = exception.resource().orElse(null);
    if (resource instanceof BranchKeyResource branchKey) {
      // With an AWS error code, an AWS call made while reading the branch key failed, for example
      // one made by a key store that you implemented.
      // Without one, the key store has no such branch key.
      Optional<String> errorCode = exception.errorCode();
      if (errorCode.isPresent()) {
        String service = exception.service().map(Service::name).orElse("AWS");
        System.err.println(
          service +
          " returned " +
          errorCode.get() +
          " while reading the branch key " +
          branchKey.id() +
          ": " +
          exception.getMessage()
        );
      } else {
        System.err.println(
          "Create the branch key " + branchKey.id() + " in the key store"
        );
      }
    } else if (resource instanceof KmsKeyResource kmsKey) {
      // keyId() is the key ARN, alias or key ID that the keyring names. region() is null for an
      // alias or a bare key ID.
      System.err.println(
        "The KMS key " +
        kmsKey.keyId() +
        " does not exist" +
        (kmsKey.region() == null ? "" : " in Region " + kmsKey.region())
      );
    } else if (resource instanceof KeyStoreTableResource keyStoreTable) {
      System.err.println(
        "The key store table " + keyStoreTable.name() + " does not exist"
      );
    } else {
      System.err.println("Not found: " + exception.getMessage());
    }
  }

  private static void handleNoMatchingDataKey(
    NoMatchingDataKeyException exception
  ) {
    // For AWS KMS and hierarchical keyrings, keyProviderInfo() names the KMS key or branch key.
    // For raw keyrings it is null.
    for (EncryptedDataKeyDescription encryptedDataKey : exception.encryptedDataKeys()) {
      String keyProviderInfo = encryptedDataKey.keyProviderInfo();
      System.err.println(
        "The item was encrypted for key provider " +
        encryptedDataKey.keyProviderId() +
        (keyProviderInfo == null ? "" : " " + keyProviderInfo) +
        "; read it with a keyring for that key"
      );
    }
  }

  private static void handleServiceException(ServiceException exception) {
    Optional<Service> service = exception.service();
    Optional<String> errorCode = exception.errorCode();
    // With no AWS error code, DynamoDB answered, but its answer does not match the request.
    if (service.equals(Optional.of(Service.DYNAMODB)) && errorCode.isEmpty()) {
      System.err.println(
        "DynamoDB returned a response that does not match the request: " +
        exception.getMessage()
      );
      return;
    }
    // AWS KMS rejected a stored key. For an AWS KMS keyring that is the item's data key, whose
    // encryption context comes from the item; for a hierarchical keyring it is the branch key
    // record. The exception's kind is the same for both, so match on the error code.
    if (
      service.equals(Optional.of(Service.KMS)) &&
      errorCode.equals(Optional.of("InvalidCiphertextException"))
    ) {
      System.err.println(
        "AWS KMS rejected a stored key: the item or its branch key record was changed, or the " +
        "key store's logical name is not the one the branch key was created with. Do not use " +
        "the item's contents: " +
        exception.getMessage()
      );
      return;
    }
    System.err.println(
      service.map(Service::name).orElse("AWS") +
      " returned " +
      errorCode.orElse("an error") +
      " (request " +
      exception.requestId().orElse("unknown") +
      "): " +
      exception.getMessage()
    );
  }

  /**
   * The same decisions as {@link #handle}, made by switching on {@code kind()} instead of testing
   * the exception's class. Use whichever style reads better in your application.
   */
  public static void handleByKind(DynamoDbEncryptionException exception) {
    if (exception.retryable()) {
      System.err.println("Retry later with backoff: " + exception.getMessage());
      return;
    }
    switch (exception.kind()) {
      case INVALID_ITEM -> System.err.println(
        "Fix or skip this item; other items can still succeed: " +
        exception.getMessage()
      );
      case VALIDATION,
        INVALID_CONFIGURATION,
        UNSUPPORTED_REQUEST -> System.err.println(
        "Fix the configuration or the request: " + exception.getMessage()
      );
      case VERIFICATION_FAILED,
        MALFORMED_HEADER_OR_FOOTER -> System.err.println(
        "The item failed verification or cannot be read. Do not trust its contents: " +
        exception.getMessage()
      );
      case MISSING_ENCRYPTION_ATTRIBUTES -> System.err.println(
        "The DB-ESDK did not write this item: " + exception.getMessage()
      );
      case NO_MATCHING_DATA_KEY, INVALID_MATERIALS -> System.err.println(
        "Check the keyring that you read the item with: " +
        exception.getMessage()
      );
      case ACCESS_DENIED,
        RESOURCE_NOT_FOUND,
        THROTTLING,
        SERVICE,
        NO_RESPONSE -> System.err.println(
        "An AWS call failed: " + exception.getMessage()
      );
      case CUSTOM_COMPONENT -> System.err.println(
        "A component you implemented failed: " + exception.getMessage()
      );
      case SECURITY_PROVIDER -> System.err.println(
        "The JVM could not run a cryptographic operation: " +
        exception.getMessage()
      );
      case INTERNAL -> System.err.println(
        "A bug in the DB-ESDK, or a failure it does not recognize; report it with this message: " +
        exception.getMessage()
      );
      // Later releases can add kinds, so handle the rest here.
      default -> System.err.println(
        "Failed (" + exception.kind() + "): " + exception.getMessage()
      );
    }
  }
}
