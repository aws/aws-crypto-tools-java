# D-066-no-gradle-dependency-locking-now: No Gradle dependency locking for now
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-2's decision list: "Sounds good on the recommendations" (decision 5, option (a))
- Recorded: 2026-12-09, by the Kiro default agent

## Decision
No lock files. The BOM and the version check already fix the SDK; lock files would need updating on every
transitive change. Revisit if a dependency other than the SDK starts to matter for the conversions.
