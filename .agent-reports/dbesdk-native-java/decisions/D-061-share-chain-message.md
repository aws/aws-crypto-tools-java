# D-061-share-chain-message: A share chain or cycle fails `BeaconConfig.Builder.build()` with a message that says what to change
- Status: approved
- Decided: by the operator, 2026-12-10: "D-061: approved as proposed (a share chain or cycle fails `BeaconConfig.Builder.build()` with the actionable message in D-061; keep Dafny's check as a backstop)", given with the open decision lists, to which the operator answered "Queue them."
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; approved 2026-12-10 (run 2026-12-10-3)

## Proposal
The spec (`beacons.md` 339-357) says only that `other` names a previously defined standard beacon, that
the lengths are equal, and that the beacon computes as if it were `other`; it has no chain or
self-share rule. Dafny adds one (`ConfigToInfo.dfy` `IsValidShare` 585-612, called from
`CheckAllBeacons` 1262-1296, after every beacon is converted): `other` must not itself be shared ("Beacon
A is shared to B which is in turn shared to C. Share chains are not allowed."; "Beacon A is shared to
itself."), and it does not enforce "previously".
In `build()`, before the object check for a shared style, if the beacon listed under the share's name is
itself shared (or is the beacon itself), throw `InvalidConfigurationException`: "Beacon dessert is shared
with fruit, but fruit is itself shared with basket. A beacon can only share with a beacon that is not
shared." The object check's "pass the object listed" advice can't be followed for a chain or cycle with
immutable objects. Keep Dafny's check as a backstop. Still open (the operator's): whether to raise the missing spec text with the DB-ESDK owners.
