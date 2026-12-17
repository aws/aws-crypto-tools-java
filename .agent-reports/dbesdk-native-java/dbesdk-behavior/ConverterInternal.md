# ConverterInternal (D-159)

No behavior change. `DynamoDbStructuredConverter` moves from the public package
`software.amazon.cryptography.dbencryptionsdk.dynamodb` to `software.amazon.cryptography.dbencryptionsdk.dynamodb.internal`,
because its methods take and return StructuredEncryption's `structuredencryption.internal.Terminal`, and SDK v2 keeps
converter implementations internal (run 2026-12-16-3 decision S1).

## 1. What changes
- The class and its two test classes move to `dynamodb.internal`; callers in `dynamodb.internal` drop their import.
- `dbesdk/build.gradle.kts`'s package comment no longer lists the converter under `dynamodb`.
- New `PublicApiTest` (ArchUnit): no public or protected method, constructor or field of a public class outside an
  `internal` package names a type from an `internal` package, generic arguments included.

## 2. Users outside `dbesdk/`
- None: `git grep DynamoDbStructuredConverter` finds no use in `dbesdk/examples`, `test-server/`, `sel/` or `mpl/`.
