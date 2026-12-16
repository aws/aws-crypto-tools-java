// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.exception.RetryableException;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.cryptography.materialproviders.DecryptionMaterials;
import software.amazon.cryptography.materialproviders.EncryptedDataKey;
import software.amazon.cryptography.materialproviders.EncryptionMaterials;
import software.amazon.cryptography.materialproviders.EsdkAlgorithmSuite;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.fakeaws.FakeAws;
import software.amazon.cryptography.materialproviders.fakeaws.ServiceError;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsKeyring;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;

// NoMatchingDataKeyException.retryable: any collected failure that is retryable, unless the thread
// was interrupted.
// The old API has no retryable(); AwsKmsMultiKeyringTest compares the throttled decrypt itself with
// the reference.
class NoMatchingDataKeyRetryTest {

  @Test
  void retryableWhenAnyFailureIsRetryable() {
    assertTrue(noMatch(new ThrottlingException("slow")).retryable());
    assertTrue(noMatch(new DispatchException("unreachable")).retryable());
    assertTrue(
        noMatch(new AccessDeniedException("no"), new ThrottlingException("slow")).retryable());
    assertTrue(
        noMatch(
                new ServiceException(
                    "busy", RetryableException.builder().message("retry me").build()))
            .retryable());
    // A custom keyring can let an AWS SDK exception through unwrapped; its place among the failures
    // does not matter.
    RetryableException unwrapped = RetryableException.builder().message("retry me").build();
    AccessDeniedException denied =
        new AccessDeniedException(
            "no",
            software.amazon.awssdk.services.kms.model.KmsException.builder().message("no").build());
    assertTrue(noMatch(unwrapped).retryable());
    assertTrue(noMatch(denied, unwrapped).retryable());
    assertTrue(noMatch(unwrapped, denied).retryable());
    // Or inside its own exception.
    assertTrue(noMatch(new IllegalStateException("caller's keyring", unwrapped)).retryable());
    // Built directly, the retry kind comes from an AWS SDK cause as for the other classes.
    assertTrue(
        NoMatchingDataKeyException.builder().message("none").cause(unwrapped).build().retryable());
    software.amazon.awssdk.core.exception.SdkException notRetryable =
        software.amazon.awssdk.core.exception.SdkException.builder().message("no").build();
    assertTrue(noMatch(notRetryable, unwrapped).retryable());
    assertFalse(noMatch(notRetryable).retryable());
  }

  // A null retry kind set on the builder is the caller's decision, so the attempts' kinds don't
  // override it.
  @Test
  void anExplicitNullRetryKindIsFinal() {
    ThrottlingException throttled = new ThrottlingException("slow");

    assertFalse(
        NoMatchingDataKeyException.builder()
            .message("none")
            .failures(Collections.singletonList(throttled))
            .retryKind(null)
            .build()
            .retryable());
    assertFalse(
        NoMatchingDataKeyException.builder()
            .message("none")
            .retryKind(null)
            .failures(Arrays.asList(new AccessDeniedException("no"), throttled))
            .build()
            .retryable());
  }

  @Test
  void notRetryableWhenNoFailureIs() {
    assertFalse(noMatch().retryable());
    assertFalse(
        noMatch(new AccessDeniedException("no"), new CryptographicException("tag")).retryable());
    assertFalse(noMatch(new IllegalStateException("a customer keyring's failure")).retryable());
  }

  @Test
  void nestedFailuresCount() {
    assertTrue(noMatch(noMatch(new ThrottlingException("slow"))).retryable());
    assertFalse(noMatch(noMatch(new AccessDeniedException("no"))).retryable());
  }

  @Test
  void anInterruptedAttemptIsNeverRetryable() {
    ThrottlingException interrupted = new ThrottlingException("slow", new InterruptedException());
    assertFalse(noMatch(interrupted).retryable());
    assertFalse(
        noMatch(
                new ThrottlingException("slow"),
                new DispatchException("cancelled", new InterruptedException()))
            .retryable());
  }

  @Test
  void aThrottledKmsDecryptIsRetryable() {
    try (FakeAws aws = FakeAws.start()) {
      KmsClient kms = aws.kmsClient("retry", "us-west-2");
      Keyring keyring =
          AwsKmsKeyring.builder()
              .kmsKeyId(aws.kms().createSymmetricKey("us-west-2"))
              .kmsClient(kms)
              .build();
      Keyring multi = MultiKeyring.builder().generator(keyring).build();
      EncryptionMaterials encrypted =
          keyring
              .onEncrypt(
                  OnEncryptRequest.builder()
                      .materials(
                          EncryptionMaterials.builder(
                                  EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                              .build())
                      .build())
              .materials();
      DecryptionMaterials start =
          DecryptionMaterials.builder(EsdkAlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF).build();
      List<EncryptedDataKey> edks = encrypted.encryptedDataKeys();

      aws.kms().fail("Decrypt", null, ServiceError.throttling("slow down"));
      assertTrue(
          assertThrows(
                  NoMatchingDataKeyException.class,
                  () ->
                      keyring.onDecrypt(
                          OnDecryptRequest.builder()
                              .materials(start)
                              .encryptedDataKeys(edks)
                              .build()))
              .retryable());
      assertTrue(
          assertThrows(
                  NoMatchingDataKeyException.class,
                  () ->
                      multi.onDecrypt(
                          OnDecryptRequest.builder()
                              .materials(start)
                              .encryptedDataKeys(edks)
                              .build()))
              .retryable());
      aws.kms().clearFailures();

      aws.kms().fail("Decrypt", null, ServiceError.accessDenied("no"));
      assertFalse(
          assertThrows(
                  NoMatchingDataKeyException.class,
                  () ->
                      multi.onDecrypt(
                          OnDecryptRequest.builder()
                              .materials(start)
                              .encryptedDataKeys(edks)
                              .build()))
              .retryable());
    }
  }

  private static NoMatchingDataKeyException noMatch(Throwable... failures) {
    return new NoMatchingDataKeyException(
        "Unable to decrypt",
        failures.length == 0 ? Collections.emptyList() : Arrays.asList(failures));
  }
}
