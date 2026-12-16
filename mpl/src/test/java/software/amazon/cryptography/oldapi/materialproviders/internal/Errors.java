// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.oldapi.materialproviders.internal;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.StringJoiner;
import java.util.regex.Pattern;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.cryptography.materialproviders.exceptions.CryptographicException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.materialproviders.internal.EcdhEdkWrapping;
import software.amazon.cryptography.materialproviders.internal.KeyringNames;
import software.amazon.cryptography.materialproviders.internal.keystore.KeyStoreOperations;
import software.amazon.cryptography.materialproviders.internal.primitives.Ecdh;
import software.amazon.cryptography.materialproviders.internal.primitives.Ecdsa;
import software.amazon.cryptography.materialproviders.internal.primitives.Rsa;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.oldapi.keystore.internal.KeyStoreConvert;
import software.amazon.cryptography.oldapi.materialproviders.model.AwsCryptographicMaterialProvidersException;
import software.amazon.cryptography.oldapi.materialproviders.model.CollectionOfErrors;
import software.amazon.cryptography.oldapi.primitives.AtomicPrimitives;
import software.amazon.cryptography.oldapi.primitives.model.AwsCryptographicPrimitivesError;
import software.amazon.cryptography.oldapi.primitives.model.OpaqueError;

/** Test adapter: native exceptions as the old API threw them. */
public final class Errors {

  // KeyringNames.incorrectRawDataKeys.
  private static final Pattern RAW_KEY_MISMATCH =
      Pattern.compile(
          "EncryptedDataKey \\d+ did not match \\w+\\. Expected: keyProviderId: .*\\.\n",
          Pattern.DOTALL);

  private static final String KEY_STORE_INTERNALS =
      KeyStoreOperations.class.getPackage().getName() + ".";

  private Errors() {}

  public static RuntimeException toOld(RuntimeException e) {
    // The old API surfaced the AWS SDK exception itself. A keyring's only attempt is the cause of
    // its
    // NoMatchingDataKeyException, which the old API still reported as a collection, below.
    if (e instanceof MaterialProvidersException
        && !(e instanceof NoMatchingDataKeyException)
        && e.getCause() instanceof SdkException) {
      return (SdkException) e.getCause();
    }
    // ErrorMessages.IncorrectDataKeys was a plain error, not a collection.
    // So was a raw keyring's "EncryptedDataKey i did not match" attempt, which tried nothing.
    if (e instanceof NoMatchingDataKeyException
        && (message(e).startsWith(KeyringNames.INCORRECT_DATA_KEYS)
            || isRawKeyMismatch((NoMatchingDataKeyException) e))) {
      return AwsCryptographicMaterialProvidersException.builder().message(message(e)).build();
    }
    if (e instanceof NoMatchingDataKeyException) {
      List<RuntimeException> list = new ArrayList<>();
      for (Throwable failure : ((NoMatchingDataKeyException) e).failures()) {
        list.add(toOld((RuntimeException) failure));
      }
      return CollectionOfErrors.builder().message(message(e)).list(list).build();
    }
    // A failure inside an asymmetric primitive surfaced as the primitives library's error, as
    // AtomicPrimitives reports it.
    // Classified by the primitives class that threw it; any other class there fails the test
    // instead of guessing.
    if (e instanceof MaterialProvidersException && e.getStackTrace().length > 0) {
      String origin = e.getStackTrace()[0].getClassName();
      if (origin.startsWith(Rsa.class.getPackage().getName() + ".")) {
        if (origin.equals(Rsa.class.getName()) || origin.equals(Ecdsa.class.getName())) {
          return AtomicPrimitives.rsaOrEcdsaError((MaterialProvidersException) e);
        }
        if (origin.equals(Ecdh.class.getName())) {
          return AtomicPrimitives.ecdhError((MaterialProvidersException) e);
        }
        if (!(isCryptographic(e) && e.getCause() instanceof GeneralSecurityException)) {
          throw new IllegalStateException(
              "no old-API mapping for a failure thrown in " + origin, e);
        }
      }
      // ECDH unwrapping checks the tag length where the Dafny-based MPL left it to AESDecrypt's
      // input check.
      // Likewise the KDF's input check, which only a shared secret of the wrong length from KMS
      // fails.
      boolean primitivesCheck =
          message(e).equals("Request does not match algorithm.")
              || message(e).equals(EcdhEdkWrapping.KDF_INPUT_INVALID);
      if (origin.equals(EcdhEdkWrapping.class.getName()) && primitivesCheck) {
        return AwsCryptographicPrimitivesError.builder().message(message(e)).build();
      }
      // The hierarchical keyring checks the branch key length where the Dafny-based MPL left it to
      // KdfCounterMode's input check.
      if (origin.equals(AwsKmsHierarchicalKeyring.class.getName())
          && message(e).equals("Kdf in Counter Mode input is invalid.")) {
        return AwsCryptographicPrimitivesError.builder().message(message(e)).build();
      }
      // A key store failure inside a keyring surfaced as the key store's own error.
      if (origin.startsWith(KEY_STORE_INTERNALS)) {
        return KeyStoreConvert.toOld((MaterialProvidersException) e);
      }
    }
    // A JCE failure inside a primitive surfaced as the primitives library's opaque error.
    if (isCryptographic(e) && e.getCause() instanceof GeneralSecurityException) {
      return OpaqueError.builder().obj(e.getCause()).build();
    }
    if (e instanceof MaterialProvidersException) {
      return AwsCryptographicMaterialProvidersException.builder().message(message(e)).build();
    }
    return e;
  }

  private static boolean isRawKeyMismatch(NoMatchingDataKeyException e) {
    return e.failures().isEmpty() && RAW_KEY_MISMATCH.matcher(message(e)).matches();
  }

  private static boolean isCryptographic(Throwable e) {
    return e instanceof CryptographicException;
  }

  /**
   * The message {@code e} was built with. A library exception's {@code getMessage()} appends its
   * service, resource, AWS error code and request ID, which the old API's messages don't have, so
   * this removes them again.
   */
  public static String message(Throwable e) {
    String message = e.getMessage();
    if (!(e instanceof MaterialProvidersException)) {
      return message;
    }
    MaterialProvidersException failure = (MaterialProvidersException) e;
    StringJoiner details = new StringJoiner(", ", "(", ")");
    details.setEmptyValue("");
    failure.service().ifPresent(service -> details.add(service.toString()));
    failure.resource().ifPresent(resource -> details.add(resource.toString()));
    failure.errorCode().ifPresent(details::add);
    failure.requestId().ifPresent(id -> details.add("Request ID: " + id));
    String suffix = details.toString();
    if (suffix.isEmpty()) {
      return message;
    }
    if (message.equals(suffix)) {
      return null;
    }
    return message.substring(0, message.length() - suffix.length() - 1);
  }
}
