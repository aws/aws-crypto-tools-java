# D-020: On decrypt, an error AWS answered with keeps its own kind (amends O-018)
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (decision 7), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 5): on decrypt, an error AWS answered with keeps its own kind
(`ThrottlingException`, `AccessDeniedException`, `ResourceNotFoundException`, else
`ServiceException`). Cases B-F confirmed as built: no AWS answer: its own kind, ranked after AWS
errors and before "for another key"; missing branch key: `ResourceNotFoundException`; RSA unwrap
failure: a decryption failure; malformed EDK under the keyring's own key: "for another key" until
the MPL's `IncorrectDataKeyException` (D-022); several such attempts: the first decides. The order
stays: decryption failure, then AWS error, then for another key. Operator: "Keep mine"
(deliberately differs from the Rust ESDK).
