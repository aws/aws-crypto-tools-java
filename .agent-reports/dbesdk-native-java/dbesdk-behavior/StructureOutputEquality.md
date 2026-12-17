# StructureOutputEquality (D-172)

`MapStructureOutput` and `PathStructureOutput` (sel, public package `structuredencryption`) drop their `equals` and
`hashCode` (run 2026-12-17-1 decision T2). They fall back to `Object` identity. Dafny's outputs are datatypes with
value equality, but nothing outside the verifier compares them: no caller in `sel/`, `dbesdk/`, `test-server/` or the
examples calls `equals` or `hashCode` on either class or puts one in a hash collection. Since D-170, the members they
compared (`Terminal`, `CryptoItem`, and inside `ParsedHeader` its `EncryptedDataKey`s and `byte[]` context values) compare by identity, so the old `equals` gave identity results for any two separately
built outputs anyway. Value equality over plaintext and data keys would invite comparing secrets.

## 1. What changes
- Both classes lose `equals` and `hashCode`; `toString` stays (it prints no value bytes, because `Terminal` keeps
  `Object.toString`).
- No other behavior changes.

## 2. Tests
- None added: the change removes code that nothing calls, so no test could tell the two versions apart except one that
  asserts `Object` identity semantics.
