// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.exceptions;

import java.io.Serializable;

/**
 * The thing a failure is about, such as a KMS key or a key store table; see {@link MaterialProvidersException#resource()}.
 * Test the subclass with {@code instanceof}: {@link KmsKeyResource}, {@link BranchKeyResource},
 * {@link KeyStoreTableResource} or {@link KeyringResource}; there are no others.
 */
// An abstract class with a package-private constructor, because this library targets Java 8, which
// has no sealed types; no other package can add a subclass.
public abstract class Resource implements Serializable {

  private static final long serialVersionUID = 1L;

  Resource() {}
}
