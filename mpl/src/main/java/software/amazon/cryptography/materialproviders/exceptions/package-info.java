// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/**
 * The exceptions the library reports. Every failure is a {@link MaterialProvidersException}, which extends
 * {@link RuntimeException}; each {@link ErrorKind} has exactly one final subclass.
 *
 * <p>Message text is for people reading logs and may change in any release. Code decides from the class,
 * {@link MaterialProvidersException#kind()}, and the accessors. A later release may add a kind, so a {@code switch}
 * over {@code kind()} should end with a {@code default} branch.
 *
 * <p>Misuse of the API is reported the standard Java way instead: a null argument throws
 * {@link NullPointerException}, and using a destroyed secret throws {@link IllegalStateException}.
 */
package software.amazon.cryptography.materialproviders.exceptions;
