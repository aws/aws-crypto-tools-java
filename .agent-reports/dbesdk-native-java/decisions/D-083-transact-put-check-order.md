# D-083-transact-put-check-order: A transact `Put` checks reserved names before the condition expression, as Dafny does
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-04-3 decision 4, option (a).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Swap a transact `Put`'s check order to Dafny's (`IsWriteable`, then `TestConditionExpression`), with a test.
