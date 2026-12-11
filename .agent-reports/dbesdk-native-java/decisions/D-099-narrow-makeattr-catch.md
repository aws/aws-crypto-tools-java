# D-099-narrow-makeattr-catch: Narrow ExpressionTokenizer.makeAttr's catch to TermLoc.make's parse failure
- Status: approved
- Decided: by the operator, 2026-12-11, answering run 2026-12-11-1's decision list (decisions 1-10, summarized in the chat) with "Sure" to the list of recommendations. Answers decision 8, option (a).
- Recorded: 2026-12-11, by the dbesdk-native-java agent (run 2026-12-11-3)

## Decision
Operator's words, from the assignment: "narrow `ExpressionTokenizer.makeAttr`'s `catch (RuntimeException)` to the parse
failure `TermLoc.make` throws, if you can show it changes no behavior Dafny has." If it can't be shown, list it
instead of changing it.
