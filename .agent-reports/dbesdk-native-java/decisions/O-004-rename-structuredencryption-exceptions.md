# O-004: Rename the implemented StructuredEncryption exception classes to the D-004 names
- Status: approved
- Decided: 2026-11-27, by the operator (Huaye), in a conversation with the Kiro default agent while reviewing run 2026-11-27-1's "Decisions waiting on the operator".
- Recorded: 2026-11-27, run 2026-11-27-1

## Operator decision (2026-11-27)
Rename the implemented StructuredEncryption exception classes to the D-004 kind names, inside
`structuredencryption.exceptions` and under `StructuredEncryptionException` (O-001):
`SerializationException` -> `MalformedHeaderOrFooterException`; `CryptographicException` ->
`VerificationFailedException` (verification failures) and `SecurityProviderException`
(random-number and primitive failures). Choose each throw site's kind against Dafny.


## Current state (47a855f)
`structuredencryption.exceptions` has `StructuredEncryptionException` (abstract parent),
`ValidationException`, `CryptographicException`, `SerializationException`, `InternalException` and
`InvalidMaterialsException` (c526ad6, 62745cd, both 2026-11-25, written before the D-004 renames).

## The change it would take
`SerializationException` -> `MalformedHeaderOrFooterException`; `CryptographicException` ->
`VerificationFailedException` for verification failures and `SecurityProviderException` for
random-number and primitive failures. Each throw site needs its new kind chosen against Dafny.

## Why it is open
It depends on O-001 (whether these sit under one parent, and whether StructuredEncryption keeps its
own parent class), which no source settles.
