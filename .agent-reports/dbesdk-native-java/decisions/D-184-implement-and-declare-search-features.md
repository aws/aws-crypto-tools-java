# D-184: Implement and declare `searchable-encryption` and `beacon-partitions`
- Status: approved
- Decided: by the operator, 2026-12-17, after run 2026-12-17-2's report said 93 commons rows never ran because
  `searchable-encryption` and `beacon-partitions` are undeclared. The operator's words: "Why are searchable-encryption
  and beacon-partitions unsupported? They should be implemented."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-4), from the assignment
- Ends the wait in O-032 ("until they can be declared").

## Decision
This is the operator's go under O-032. Implement whatever is still missing and declare `searchable-encryption` and
`beacon-partitions` in `test-server/dbesdk/feature-config.json`. It is the highest-priority item of run 2026-12-17-4
after the unpushed work is reviewed and pushed. Rows that need the commons model change `multi: MultiKeyStore` on
`BeaconKeySource` are listed for the operator; that alone is not a reason to undeclare either feature.
