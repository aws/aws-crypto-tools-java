# D-072-db-esdk-attempt-gives-new-exception: A DB-ESDK exception reported as an attempt gives a new exception of its kind
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-10-1 decision 6, option (a) (keep as built).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Keep as built: a DB-ESDK exception reported as an attempt inside an MPL `NoMatchingDataKeyException` gives a
new exception of that kind with the attempt in `failures()`.
