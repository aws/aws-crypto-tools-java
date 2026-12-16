package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

/** Whether a field is included in the signature (StructuredEncryption.smithy {@code AuthenticateAction}). */
public enum AuthenticateAction {
  SIGN,
  DO_NOT_SIGN,
}
