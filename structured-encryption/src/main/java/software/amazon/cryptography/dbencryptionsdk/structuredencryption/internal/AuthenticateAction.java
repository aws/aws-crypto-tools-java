// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/** Whether a field is included in the signature (StructuredEncryption.smithy {@code AuthenticateAction}). */
public enum AuthenticateAction {
  SIGN,
  DO_NOT_SIGN,
}
