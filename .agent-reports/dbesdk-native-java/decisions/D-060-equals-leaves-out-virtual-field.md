# D-060-equals-leaves-out-virtual-field: `StandardBeacon.equals`/`hashCode`/`toString` do not include the kept virtual field
- Status: open
- Decided: proposed by run 2026-12-04-1 (decision 1) and agreed in the Kiro default agent's reply of 2026-12-04; the operator did not say so explicitly
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet

## Proposal
Within one `BeaconConfig`, a beacon over field `v` and one named `v` resolve the same (O-035), so the
object check (O-029) accepts either. Including the field would make the two differ and make a
name-built beacon fail the match against a field-built one. Don't build on it until the operator
confirms.
