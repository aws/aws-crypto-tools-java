# D-090-unreachable-checks-internal: Unreachable checks are `InternalException`, except "no KeyId found in query"
- Status: approved
- Decided: by the operator, 2026-12-10, answering run 2026-12-10-2's decision list: "Sounds good", to the reply that built 1-8 as recommended and recommended (a) for 9. Answers run 2026-12-10-2 decision 5.
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Unreachable checks are `InternalException`, except "Need KeyId ... no KeyId found in query", which is
`UnsupportedRequestException`. As built in OneErrorFormat.
