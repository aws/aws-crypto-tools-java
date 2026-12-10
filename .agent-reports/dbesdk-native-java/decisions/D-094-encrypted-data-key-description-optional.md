# D-094-encrypted-data-key-description-optional: `EncryptedDataKeyDescription` with `Optional<String>` accessors, and `NoMatchingDataKeyException.encryptedDataKeys()`
- Status: approved
- Decided: by the operator, 2026-12-10, answering run 2026-12-10-2's decision list: "Sounds good", to the reply that built 1-8 as recommended and recommended (a) for 9. Answers run 2026-12-10-2 decision 9, option (a).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Build `EncryptedDataKeyDescription` (`fromItem(Map<String, AttributeValue>)`, `fromHeader(byte[])` returning
`List<EncryptedDataKeyDescription>`; `keyProviderId()`, `hasAwsKmsKeyProviderId()`,
`hasAwsKmsHierarchyKeyProviderId()`, and `Optional<String>` `keyProviderInfo()`, `branchKeyId()`,
`branchKeyVersion()` and the rest, consistent with D-029) and `NoMatchingDataKeyException.encryptedDataKeys()` as
run 2026-12-10-2 proposed (empty when the attempts don't share one item, D-043). `fromItem` on an item with no
`aws_dbe_head` throws `MissingEncryptionAttributesException`. PR #16's two lines comparing
`keyProviderInfo() == null` and `branchKeyVersion() != null` change to the `Optional` form: the operator's edit.
