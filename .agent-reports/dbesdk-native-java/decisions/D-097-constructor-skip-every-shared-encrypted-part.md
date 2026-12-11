# D-097-constructor-skip-every-shared-encrypted-part: Widen the constructor skip to every shared encrypted part
- Status: approved
- Decided: by the operator, 2026-12-11, answering run 2026-12-11-1's decision list (decisions 1-10, summarized in the chat) with "Sure" to the list of recommendations. Answers decision 3, option (b); with decision 11 (the matching test follows).
- Recorded: 2026-12-11, by the dbesdk-native-java agent (run 2026-12-11-3)

## Decision
Operator's words, from the assignment: "widen the constructor skip to every shared encrypted part (message-only), as
in commit 97a104a9's idea." Amends D-057: the skip covers every shared encrypted part, named by a constructor or not,
because Dafny converts every shared encrypted part before any compound beacon (`ConfigToInfo.dfy` 371).
