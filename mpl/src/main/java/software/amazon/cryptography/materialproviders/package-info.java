// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/**
 * Material Providers Library: the types that the AWS Encryption SDK and the AWS Database Encryption
 * SDK use to obtain data keys.
 *
 * <p>This is major version 2 of {@code
 * software.amazon.cryptography:aws-cryptographic-material-providers}. It replaces the Dafny-based
 * 1.x releases in the same packages, so the two cannot share a classpath.
 *
 * <p>Contracts that hold for every public type unless its documentation says otherwise:
 *
 * <ul>
 *   <li>Value types are immutable. Byte arrays and collections are copied when passed in and when
 *       returned.
 *   <li>No method returns null; absent values are {@link java.util.Optional} or empty collections.
 *   <li>Failures the library reports extend {@link
 *       software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException};
 *       message text is not a contract. The library reports misuse the standard Java way: a null
 *       argument throws {@link NullPointerException}.
 *   <li>Types with several fields build themselves with a static {@code builder()}. Builders are
 *       not thread-safe. Like every other method, a builder setter throws {@link
 *       NullPointerException} for a null argument; {@code build()} throws {@link
 *       software.amazon.cryptography.materialproviders.exceptions.ValidationException} for a
 *       required member that was never set.
 * </ul>
 */
package software.amazon.cryptography.materialproviders;
