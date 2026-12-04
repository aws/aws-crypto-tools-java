# D-016: One error format for the whole DB-ESDK; the module-specific exception types go
- Status: approved
- Decided: 2026-11-30 to 2026-12-03, by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
Operator's words: "I want it to also follow dbesdk's error handling decisions and format, not have
its own thing going on".

From the assignment (item 1, with item 9 = decision 9): only `dynamodb.exceptions` classes leave a
public DB-ESDK operation, under O-001, O-006, O-013, O-018..O-021. Delete
`itemencryptor.DynamoDbItemEncryptorException`, `transforms.DynamoDbEncryptionTransformsException`,
`dynamodb.DynamoToStructException` and `dynamodb.BeaconException`, and convert every throw site to
the kind the failure flow map and the operator's examples give it. Item encryptor: missing key
attribute or attribute with no action -> `InvalidItemException`; keyring/CMM misconfiguration ->
`InvalidConfigurationException`; bad header -> `MalformedHeaderOrFooterException`
(`MissingPartitionOrSortKeyExample`, `KeyringOrCmmErrorsExample`). A site that fits no kind is
listed for the operator, not guessed. `NumberNormalizer.InvalidNumber` stays private and must never
escape. Settles O-034.
