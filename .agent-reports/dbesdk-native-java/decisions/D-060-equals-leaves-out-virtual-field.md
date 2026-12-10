# D-060-equals-leaves-out-virtual-field: `StandardBeacon.equals`/`hashCode`/`toString` do not include the kept virtual field
- Status: approved
- Decided: by the operator, 2026-12-10: "D-060: approved as proposed (`StandardBeacon.equals`/`hashCode`/`toString` leave out the kept virtual field)", given with the open decision lists, to which the operator answered "Queue them."
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; approved 2026-12-10 (run 2026-12-10-3)

## Proposal
Within one `BeaconConfig`, a beacon over field `v` and one named `v` resolve the same (O-035), so the
object check (O-029) accepts either. Including the field would make the two differ and make a
name-built beacon fail the match against a field-built one. Approved as proposed.
