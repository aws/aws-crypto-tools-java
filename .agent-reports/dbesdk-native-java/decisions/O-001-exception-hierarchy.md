# O-001: Exception hierarchy (error-handling proposal 1E)
- Status: approved, with a change
- Decided: 2026-11-27, by the operator (Huaye), in a conversation with the Kiro default agent while reviewing run 2026-11-27-1's "Decisions waiting on the operator".
- Recorded: 2026-11-27, run 2026-11-27-1

## Operator decision (2026-11-27)
- Every native DB-ESDK exception extends one unchecked parent, `DynamoDbEncryptionException`
  (which extends `RuntimeException`), with `ValidationException` and its three subclasses
  `InvalidConfigurationException`, `UnsupportedRequestException` and `InvalidItemException`,
  as proposed in 1E.
- Change: StructuredEncryption is a separate library (D-001), so it never uses
  `DynamoDbEncryptionException`. It keeps its own unchecked parent,
  `structuredencryption.exceptions.StructuredEncryptionException`, and its own classes for the
  same kinds (D-004).
- Why a shared parent rather than bare `RuntimeException`: one catch type means "any DB-ESDK
  failure" without also catching unrelated bugs such as `NullPointerException`.


## The proposal
Every native DB-ESDK exception is a subclass of one unchecked parent, `DynamoDbEncryptionException`.
`ValidationException` has three subclasses, `InvalidConfigurationException`,
`UnsupportedRequestException` and `InvalidItemException`; plain `ValidationException` stays for
search, partition, multi-tenant and MPL-copied checks.

## Why it is open
The failure flow map presents it as the proposal and lists 1E among the open questions:
- Opening paragraph: "the native kinds are recommendations that have not been decided or implemented."
- References: "Open questions 1E, 1F, 1H, 1I, 3B, 4A, 4D, 4E, 4F."
The sidekirb log calls the 2026-11-26 update "the final exception design", and the operator's
examples already catch these classes, so the operator may consider it settled. No source says so
directly.

## Sources
- `~/workplace/HuayePersonalNotes/src/HuayePersonalNotes/2 - Literature/DB-ESDK Failure Flow Map.md` (2.1, "Kinds"; 2.11; References).
- Design proposal: Chorus `9vK8HD78rcGe` (not readable from this agent; the vault note cites it).

## What waits on it
O-004 (renaming the implemented StructuredEncryption classes), and every new exception class in
DynamoDbItemEncryptor, DynamoDbEncryptionTransforms and the interceptor.
