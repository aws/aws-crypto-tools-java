# D-064-structured-encryption-jce-messages: StructuredEncryption's JCE conversions copy the JCE exception's message
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-2's decision list: "Sounds good on the recommendations" (decision 3, option (b))
- Recorded: 2026-12-09, by the Kiro default agent

## Decision
The ten JCE conversions in StructuredEncryption that write their own message ("AES-GCM field encryption
failed", "SHA-384 unavailable" and the like) copy the JCE exception's message instead (D-046), with the JCE
exception kept as the cause as today. One rule in both libraries. A message the library writes about its
own failed check (no JCE exception involved) stays its own.
