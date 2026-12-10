# D-084-no-beacon-encrypted-attribute-refusal: A Query/Scan expression that reads an `ENCRYPT_AND_SIGN` attribute is refused even with no beacon
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-04-3 decision 5, option (a).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Native refuses it as Dafny does ("Query is using encrypted field", `DDBSupport.dfy` 341-348, 421-428;
`FilterExpr.dfy` 2013-2043). The commons conformance test text goes under "Actions for the operator"; the operator
adds it to commons.
