# O-029: A beacon object passed in configuration must equal the one of that name listed in the configuration
- Status: approved
- Proposed: run 2026-12-01-1 ("Decisions waiting on the operator", item 5)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-02-1
- Recorded: 2026-12-02, run 2026-12-02-1

## Decision
Operator's words (decision 5, revised by the operator): "where a configuration takes a beacon
object (`EncryptedPart.beacon(StandardBeacon)`, `BeaconStyle.shared(StandardBeacon)`,
`BeaconStyle.sharedSet(StandardBeacon)`, and any constructor part that names a part), the library
checks that the object equals (value equality) the one of that name listed in the configuration,
and throws `InvalidConfigurationException` naming both when it doesn't. Two beacons built
separately with the same settings are equal and match; the same name with any different setting
doesn't. The operator chose this on its merits, not to match the examples: passing an object
whose settings are ignored would mislead. It needs decision 7's `equals` first, so build it in the
component after decision 7's, not in C."

Option (c) of run 2026-12-01-1's decision 5, required (not optional). Order: after O-031's
component. Note for that component: this is stricter than Dafny, which matches by name only
(ConfigToInfo.dfy); record it as a divergence when building it.

## Operator's words, 2026-12-02 (assignment for run 2026-12-02-2)
The operator, after the explanation: "Then matching the objects sounds good." The assignment's
wording of the component: "where a configuration takes a beacon object
(`EncryptedPart.beacon(StandardBeacon)`, `BeaconStyle.shared(StandardBeacon)`,
`BeaconStyle.sharedSet(StandardBeacon)`, and any constructor part that refers to a part), building
the configuration checks that the object equals (component 1's value equality) the one of that name
listed in the configuration, and throws `InvalidConfigurationException` naming both when it
doesn't. Two beacons built separately with the same settings are equal and match; the same name
with any different setting doesn't. A name with no listed beacon keeps today's error."

Differences from the wording above: "refers to a part" (constructor parts take an `EncryptedPart`
or `SignedPart` object and are matched to the listed part of that name), and "A name with no listed
beacon keeps today's error". Built in run 2026-12-02-2 as component BeaconObjectMatch.

## Where the check runs, 2026-12-02 (recorded run 2026-12-03-1): O-040
The check need not match Dafny's error order, "since it's covering more (tighter)". "Make it more
idiomatic." It runs in `BeaconConfig.Builder.build()` (O-040). Accessors: O-039. Equality: O-035.

## Extended to virtual fields, 2026-12-03 (recorded run 2026-12-04-1): O-042
