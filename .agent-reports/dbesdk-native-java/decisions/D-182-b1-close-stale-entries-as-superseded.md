# D-182: Close the 11 stale progress entries as superseded, naming the covering components
- Status: approved
- Decided: by the operator, 2026-12-17. The operator was shown run 2026-12-17-2's list (U1-U4, P1, B1, K1, each with a recommendation) and replied: "I take the recommendations, can you finish all the work and push? Make sure there's nothing missing."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-3), from the assignment
- Answers runs/2026-12-17-2.md decision B1.

## Decision
The assignment's wording: B1: option (a): close the 11 stale progress entries as superseded, naming the covering components. `loop_state.py set-status <Component> superseded --by <DoneComponent>[,<DoneComponent>...]` now exists (HF-22 applied in CryptoToolsAISkills 6835961; mark HF-22 applied).
