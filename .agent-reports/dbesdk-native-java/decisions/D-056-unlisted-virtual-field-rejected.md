# D-056-unlisted-virtual-field-rejected: `BeaconConfig.Builder.build()` rejects a beacon built with `virtualField(f)` whose `f` is not in `virtualFields`
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-04-1's decision 3: "Sure."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
`InvalidConfigurationException` naming the beacon and the field. Stricter than Dafny on purpose: Dafny
cannot know the caller meant a virtual field, and when `f.name()` is an encrypted attribute it silently
builds a beacon over the attribute.
