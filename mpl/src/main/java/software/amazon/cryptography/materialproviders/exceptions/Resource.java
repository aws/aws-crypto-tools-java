// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.io.Serializable;

/**
 * The thing a failure is about, such as a KMS key or a key store table; see {@link MaterialProvidersException#resource()}.
 * Test the implementation with {@code instanceof}: {@link KmsKeyResource}, {@link BranchKeyResource},
 * {@link KeyStoreTableResource} or {@link KeyringResource}. Libraries built on this one may add their own.
 */
public interface Resource extends Serializable {}
