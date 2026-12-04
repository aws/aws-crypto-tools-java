# D-004: Native exception kind names
- Status: approved for the names only. The class structure is O-001.
- Decided: 2026-11-25 to 2026-11-26, each rename at the operator's request, recorded by sidekirb
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
Each kind has one name across the DB-ESDK, MPL and StructuredEncryption:

| Kind | Used for (failure flow map) |
|---|---|
| `MissingEncryptionAttributesException` | no `aws_dbe_head` and `aws_dbe_foot` on a read (R6); no header in GetEncryptedDataKeyDescription |
| `MalformedHeaderOrFooterException` | header or footer present but malformed (R6, R7, R8, R10) |
| `VerificationFailedException` | schema changed, commitment, recipient tag, signature, AES-GCM failures (R7, R9, R10) |
| `SecurityProviderException` | random-number and primitive failures (W4, W9, W12, S3) |
| `NoResponseException` | an AWS endpoint did not answer |
| `InvalidConfigurationException`, `UnsupportedRequestException`, `InvalidItemException` | the three `ValidationException` subclasses (configuration, request shape, item content) |

These replace `SerializationException` (became `MalformedHeaderOrFooterException`),
`CryptographicException` (split into `VerificationFailedException` and
`SecurityProviderException`), `DispatchException` (became `NoResponseException`),
`PlaintextItemException` and `PlaintextReadNotAllowedException` (became
`MissingEncryptionAttributesException`).

## Sources
- `~/workplace/HuayePersonalNotes/src/HuayePersonalNotes/0 - Journal/Agent Activity/sidekirb-log.md`:
  - "edit | 2026-11-25 | MissingEncryptionAttributesException": "At Huaye's request, renamed the "no aws_dbe_head and aws_dbe_foot" kind to MissingEncryptionAttributesException at R6 and in the GetEncryptedDataKeyDescription line (2.8) of [[DB-ESDK Failure Flow Map]], replacing PlaintextReadNotAllowedException and PlaintextItemException."
  - "edit | 2026-11-25 | Exception renames in the failure map": "At Huaye's request, in [[DB-ESDK Failure Flow Map]]: SerializationException → MalformedEncryptionAttributesException; CryptographicException split into ItemVerificationFailedException (verification failures) and SecurityProviderException (random-number and primitive failures); DispatchException → NoResponseException, with missing credentials or Region as InvalidConfigurationException."
  - "edit | 2026-11-25 | Final names for verification and malformed kinds": "At Huaye's request, renamed ItemVerificationFailedException → VerificationFailedException and MalformedEncryptionAttributesException → MalformedHeaderOrFooterException in [[DB-ESDK Failure Flow Map]], so each kind has one name across the DB-ESDK, MPL and StructuredEncryption."
  - "edit | 2026-11-26 | Failure map brought up to the final exception design": "Updated [[DB-ESDK Failure Flow Map]] with the ValidationException subclasses (InvalidConfigurationException, UnsupportedRequestException, InvalidItemException), the supplied-beacon and itemEncryptor rulings, the non-DynamoDB interceptor kind, the legend as MalformedHeaderOrFooterException, the GetEncryptedDataKeyDescription split, and the credentials classification. Chorus uerWziaVzgYL still disconnected; markdown given to Huaye to paste."
- The same names are used by the operator's examples on `dbesdk-native-java-error-handling-examples`
  (`dbesdk/examples/.../errorhandling/`, merged into this branch in f0c4c02).

## Caveat for the operator (resolved 2026-11-27)

Confirmed by the operator on 2026-11-27: the names are decided, because the operator's examples already use them. The text below is kept for history.

The failure flow map itself still says the kinds are not decided: "the native kinds are
recommendations that have not been decided or implemented" (opening paragraph) and "**Native
status.** Every native kind above is a recommendation in the design proposal." (2.11). This record
treats the names as chosen because each rename was made at the operator's request. Confirm, or set
this record back to open. Also: the sidekirb log for 2026-11-25 says missing credentials or Region
become `InvalidConfigurationException`, while the map's 2.1 now says they are usually
`ValidationException`, copied from MPL. The map is the later text; that classification is O-002.

## Native status
Not applied. The implemented StructuredEncryption classes still use the old names
(`CryptographicException`, `SerializationException`; c526ad6). See O-004.
