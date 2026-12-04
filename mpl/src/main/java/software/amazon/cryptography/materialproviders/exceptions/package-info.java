// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/**
 * Exceptions the library throws on purpose, all extending {@link MaterialProvidersException}.
 *
 * <p>Each exception has a {@link ErrorKind}; builders report invalid settings with {@link ValidationException}.
 * Exceptions thrown by caller-provided keyrings, managers, caches, and suppliers propagate unchanged,
 * except that a multi keyring collects its children's decrypt failures (see {@link NoMatchingDataKeyException}).
 * Message text is for people and may change in any release; branch on the exception type and accessors.
 *
 * <p>A failure of a call to AWS KMS or DynamoDB names the {@link Service} and, where the library knows it, the
 * {@link Resource}: a {@link KmsKeyResource}, a {@link KeyStoreTableResource}, or a {@link BranchKeyResource} for a
 * branch key the key store does not have. {@link MaterialProvidersException#awsErrorCode()} and
 * {@link MaterialProvidersException#requestId()} come from the AWS SDK exception that is the cause.
 * A multi keyring that wraps a child keyring's failure names the child with a {@link KeyringResource}.
 */
package software.amazon.cryptography.materialproviders.exceptions;
