# MainMergePort: behavior spec

Component of runs 2026-12-16-1 and 2026-12-16-2 (D-130, D-158). It merges origin/main f99a3f9f and ports the branch
to main's layout, Java 8 language level and API (mpl, sel, dbesdk main code and tests) and main's format (mpl). It is a
mechanical change: **no observable behavior of the MPL, Structured Encryption or the DB-ESDK changes.** The rules for
each Java 9+ construct are in `planning/main-port-plan.md` ("Java 8 rewrite rules").

Dafny source: unchanged by this component; the behavior specs of the ported modules (StructuredEncryption.md,
DynamoToStruct.md, DynamoDbItemEncryptor.md, DynamoDbEncryptionTransforms.md, Beacon*.md) still describe the code.

## Invariants a reviewer checks
1. Every result, exception kind and message is the same as before the port, for every input, including null elements
   passed to public builders (they still fail with `NullPointerException`, as `List.copyOf` did) and unmodifiable results.
2. An expression that had side effects or cost (a key store lookup, a cache read) is still evaluated once.
3. Exhaustive switches keep their cases and order; an impossible case throws instead of falling through.
4. Public API keeps its members and accessibility: types that were records keep public constructors where the record's
   was public; sealed types keep their closed set (abstract class with package-private constructor, or a documented
   interface).
5. Tests assert what they asserted before; only Java 9+ calls change (Java 8 forms, `TestMaps`, `TestStrings`).
6. Examples (`dbesdk/examples`) may use newer Java (D-158); their edits follow D-027, D-082, D-094, D-096, D-148.

## Discovery checklist
- [x] Plan read: `planning/main-port-plan.md`
- [x] Constructs listed by `git grep` (plan's table) and by the Java 8 compile
- [x] No `.dfy` change needed (mechanical port)
- [x] Open decisions listed in the run reports (Q1-Q4)
