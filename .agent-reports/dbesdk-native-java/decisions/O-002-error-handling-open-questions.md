# O-002: Remaining error-handling proposal questions
- Status: approved: take the proposal's answers
- Decided: 2026-11-27, by the operator (Huaye), in a conversation with the Kiro default agent while reviewing run 2026-11-27-1's "Decisions waiting on the operator".
- Recorded: 2026-11-27, run 2026-11-27-1

## Operator decision (2026-11-27)
Adopt the design proposal's (Chorus `9vK8HD78rcGe`) recommended answer for each of 1F, 1H, 1I,
3B, 4A, 4D, 4E and 4F, and for the credentials/Region classification. Where the failure flow map
states the answer (1H, 3B, 4A, 4D, 4F, and credentials/Region as "usually `ValidationException`,
copied from MPL" in 2.1), use it. The map doesn't state 1F, 1I or 4E, and this agent can't read
Chorus: before building on those three, ask the operator or sidekirb to copy the proposal's text
for them into `../planning/`, and don't guess.


The failure flow map lists these as open questions of the design proposal (Chorus `9vK8HD78rcGe`).
What each covers, as far as the map states it:

| Question | What the map says about it |
|---|---|
| 1F | Listed as open; the map does not describe it |
| 1H | A conflict (`ConditionalCheckFailedException`, `TransactionConflictException`) from a component's own DynamoDB call is `ServiceException` (2.9, "proposal 1H, 4D") |
| 1I | Listed as open; the map does not describe it |
| 3B | A tampered encryption context: `VerificationFailedException` for Raw AES and hierarchical keyrings, `ServiceException` with `awsErrorCode()` `InvalidCiphertextException` for AWS KMS keyrings |
| 4A | Read failures are thrown from `afterExecution`, not wrapped in `SdkClientException` as Dafny does |
| 4D | See 1H |
| 4E | Listed as open; the map does not describe it |
| 4F | Whether the exception from a multi-item read identifies the failing item |

Also open, per the map's 2.11: errors of the legacy override path, async client support, and MPL's
own exception names (`CryptographicException`, `DispatchException`) until the MPL owners decide.
Missing AWS credentials or Region: the map's 2.1 says "usually `ValidationException`, copied from
MPL"; the sidekirb log for 2026-11-25 said `InvalidConfigurationException`.

## Sources
- `~/workplace/HuayePersonalNotes/src/HuayePersonalNotes/2 - Literature/DB-ESDK Failure Flow Map.md` (Key Points, 2.1, 2.7, 2.9, 2.11, References).
