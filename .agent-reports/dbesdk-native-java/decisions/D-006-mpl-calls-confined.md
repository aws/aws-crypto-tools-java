# D-006: One dbesdk module; every MPL call confined to `dynamodb.internal.mpl`
- Status: approved; module layout superseded by D-007 (2026-11-27)
- Decided: 2026-10-27 (recorded as a confirmed decision, replacing an earlier separate-module choice)
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
The bridge to the MPL lives in the core module under
`software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl`. No other main class may call
`materialproviders.MaterialProviders` or `keystore..`; `MplConfinementTest` (ArchUnit) enforces it.
Config types may still name MPL handle types (keyring, CMM, algorithm suite).

## Sources
- `../planning/mpl-bridge-P0-record.md`, "Confirmed decisions": "- **O2 — one module, MPL calls confined to `dynamodb.internal.mpl`** (Option C), replacing the
  earlier separate-module choice. Enforced by `MplConfinementTest` (ArchUnit)."
- `../planning/mpl-isolation-rewrite-plan.md` still says "**DECIDED 2026-10-27: Option A — a separate
  `dbesdk-mpl-bridge` Gradle module (O2).**"; the P0 record supersedes it, and the code (8e60cc1)
  follows the P0 record.

## Not settled by this decision
Which MPL types may appear in the public API, and how MPL errors surface, are part of O-001/O-002.

## Superseded in part (2026-11-27, run 2026-11-27-4)
StructuredEncryption is now a separate library (D-007), so there is no longer one module. The CMM
calls moved with it to `structuredencryption.internal.mpl`, confined there by its own
`ArchitectureTest`. In `dbesdk`, `MplConfinementTest` still confines the remaining MPL calls
(key-store `GetBeaconKey`, `MplBeaconKeyRetriever`) to `dynamodb.internal.mpl`.
