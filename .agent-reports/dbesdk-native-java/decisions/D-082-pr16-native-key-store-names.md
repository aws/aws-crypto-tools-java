# D-082-pr16-native-key-store-names: PR #16 uses the native MPL's key store names
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-04-2 decision 9, option (a).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
The direction: PR #16 uses `software.amazon.cryptography.materialproviders.keystore.KeyStore` and
`KmsConfiguration`, and drops or replaces `software.amazon.awssdk.arns.Arn`. The edit is the operator's, not the
agent's.
