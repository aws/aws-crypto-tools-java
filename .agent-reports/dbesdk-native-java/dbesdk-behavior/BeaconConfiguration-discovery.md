# BeaconConfiguration discovery checklist (run 2026-12-01-1)

- [x] 1. Located: `DynamoDbEncryption/dafny/DynamoDbEncryption/src/` (ConfigToInfo.dfy, SearchInfo.dfy) and `DynamoDbEncryptionTransforms/src/Index.dfy`, DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-01).
- [x] 2. Smithy model: `DynamoDbEncryption.smithy` 323-875 (constraints, required members, unions).
- [x] 3. Read in full: ConfigToInfo.dfy (1304 lines); SearchInfo.dfy KeySource and MakeBeaconVersion (140-480, 729-766); Index.dfy 60-79, 120-200.
- [x] 4. Contracts: the `ensures` on Convert, ConvertVersion, MakeKeySource, AddVirtualFields, AddStandardBeacons, GetSignedParts, GetEncryptedParts, CreateCompoundBeacon, AddCompoundBeacons, CheckAllBeacons; restated in BeaconConfiguration.md §2.
- [x] 5. Tests: `test/ConfigToInfo.dfy` (two beacons one location, two virtual fields one location, virtual field and beacon same location, signed beacon vs attribute name); the messages match §2.
- [x] 6. Spec prose: search-config.md and beacons.md "MUST fail" lines compared; one disagreement (signed part SIGN_AND_INCLUDE accepted by Dafny), §6.
- [x] 7. Non-obvious: sorted vs configuration order, DO_NOTHING allowed-unsigned overlap, IsConfigured before augmentation, key store info read once (§4).
- [x] 8. Non-goals: partitions (B), multi key store, ResolveAttributes (C), `CacheType.Shared` (§5).
- [x] 9. Spec written: BeaconConfiguration.md.
- [x] 10. Source pointers: §7, line numbers checked with grep against the fetched files.
- [x] 11. Decisions: the public shapes are settled by the proposal, O-017 and O-021; O-025 settles beacon key read failures. Open items found here are listed in run 2026-12-01-1's report (runtime beacon failure kind, multi key store, `CacheType.Shared`, internal.search being public), none of which this component's code depends on.
