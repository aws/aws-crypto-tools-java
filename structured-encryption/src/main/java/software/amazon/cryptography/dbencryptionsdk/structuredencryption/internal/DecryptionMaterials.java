// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

import java.security.PublicKey;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Resolved decryption materials — the output of a CMM's DecryptMaterials, passed
 * to the pipeline as plain data. The
 * suite here governs all decryption crypto and may differ from the header's.
 *
 * @param plaintextDataKey the data key, or {@code null} when the CMM returned none
 * @param algorithmSuite the DBE suite, or {@code null} when the CMM returned another suite
 * @param symmetricSigningKey the signing key for the data key that decrypted
 * @param verificationKey supplies the ECDSA verification key when the signature is verified;
 *     present only for a signing suite. It throws there if the materials manager's key can't be
 *     used, which is where Dafny first uses the key.
 */
public record DecryptionMaterials(
  byte[] plaintextDataKey,
  AlgorithmSuite algorithmSuite,
  Map<String, byte[]> encryptionContext,
  byte[] symmetricSigningKey,
  Supplier<PublicKey> verificationKey
) {}
