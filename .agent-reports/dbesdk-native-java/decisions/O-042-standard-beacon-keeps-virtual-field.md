# O-042: `StandardBeacon` keeps the `VirtualField` object; `BeaconConfig.Builder.build()` checks it equals the listed one
- Status: approved
- Proposed: run 2026-12-03-1 ("Decisions waiting on the operator", item 3)
- Decided: 2026-12-03, by the operator, in the assignment for run 2026-12-04-1
- Recorded: 2026-12-04, run 2026-12-04-1

## Decision
Operator's words: "sure", to: "the beacon keeps the `VirtualField` object, not only its name, and
`BeaconConfig.Builder.build()` checks that the field passed equals (value equality, O-035) the one
of that name in `virtualFields`, throwing `InvalidConfigurationException` that names the beacon,
the field passed, the field listed and what differs, as O-039/O-040 do for beacons and parts. A
beacon naming a virtual field that isn't listed keeps today's error."

- Extends O-029 to `StandardBeacon.Builder.virtualField(VirtualField)`; the check runs in
  `build()` (O-040). Stricter than Dafny, which matches by name only.
- Built in run 2026-12-04-1 as component BeaconVirtualFieldMatch.
