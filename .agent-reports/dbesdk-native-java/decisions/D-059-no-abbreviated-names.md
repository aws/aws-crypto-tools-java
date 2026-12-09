# D-059-no-abbreviated-names: No shortened names in identifiers: full words, idiomatic, consistent, easy to read
- Status: approved
- Decided: by the operator, 2026-12-04: "make sure there is no shorthanded names like loc. The code should be idiomatic, consistent, and easy to read."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
Rename abbreviated identifiers to full words across `dbesdk/`, `structured-encryption/`,
`test-server/dbesdk/` and their tests (counts in main code at 2026-12-04: `loc` 57, `attr` 57, `TermLoc`
46, `ctx` 13, `edk` 12, `cb` 4, `idx` 2, `ddb` 1; for example `TermLoc` -> `TerminalLocation`, `loc` ->
`location`, `attr` -> `attribute`, `ctx` -> `context`, `edk` -> `encryptedDataKey`, `idx` -> `index`,
public `attrToStructured` -> `attributeToStructured`). Keep established acronyms that are names in their
own right and that the examples or AWS SDK v2 use (`cmm`, `KMS`, `HMAC`, `AES`, `ID`, `ARN`, `SDK`,
`CBOR`), cased as SDK v2 does. Leave `mpl/` alone except where a DB-ESDK signature exposes a name. As its
own component, with mechanical commits and no behavior change; list every public rename and check that
no example needs a change. The rule applies to all new code too.
