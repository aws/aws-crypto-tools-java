# Design proposal: `ItemBranchKeyIdSupplier` and `BranchKeyIdRequest` (run 2026-11-28-2, step 4)

Dafny at DB-ESDK `origin/main` 2c5c6d2e: `DynamoDbEncryption/Model/DynamoDbEncryption.smithy`
878-930 (`DynamoDbKeyBranchKeyIdSupplier`, `GetBranchKeyIdFromDdbKey`,
`CreateDynamoDbEncryptionBranchKeyIdSupplier`), `src/DynamoDbEncryptionBranchKeyIdSupplier.dfy`,
`DynamoDbItemEncryptor/src/Util.dfy` 81-171 (`ConvertContextForSelector`).

## What the examples fix (D-010)

`keyring/ExampleBranchKeyIdSupplier.java` and `keyring/HierarchicalKeyringExample.java` 90-106:
- `class ExampleBranchKeyIdSupplier implements ItemBranchKeyIdSupplier`, overriding
  `String getBranchKeyId(BranchKeyIdRequest request)`; both types in `dbencryptionsdk.dynamodb`.
- `request.attributes().get("partition_key")` returns an `AttributeValue`.
- It is passed straight to MPL `AwsKmsHierarchicalKeyring.builder().branchKeyIdSupplier(...)`,
  which takes MPL `BranchKeyIdSupplier`; so `ItemBranchKeyIdSupplier` extends it. The
  error-handling example `CustomBranchKeyIdSupplierErrorsExample.java` 96 writes it as a lambda, so
  it has exactly one abstract method.
- The Javadoc says the request "also carries the table name and the key attribute names" and
  `attributes()` holds the partition key, the sort key and every signAndIncludeInEncryptionContext
  attribute.

These determine the interface completely. They leave open the request's other accessor names.

## Shape (as built, after independent review 1)

```java
@FunctionalInterface
public interface ItemBranchKeyIdSupplier extends BranchKeyIdSupplier {
  String getBranchKeyId(BranchKeyIdRequest request);

  // MPL entry point: decodes the encryption context, then calls the method above. Don't override.
  @Override
  default GetBranchKeyIdResponse getBranchKeyId(GetBranchKeyIdRequest request);
}

public final class BranchKeyIdRequest {          // immutable, builder, toBuilder, equals
  Map<String, AttributeValue> attributes();      // exactly Dafny's ddbKey
}
```

`attributes()` is exactly Dafny's `ddbKey`: the key values and signAndIncludeInEncryptionContext
attributes, plus, for a version 2 context, `aws_dbe_table_name`, `aws_dbe_partition_name` and
`aws_dbe_sort_name`. The first version added `logicalTableName()`, `partitionKeyName()` and
`sortKeyName()`; review 1 found them unapproved (the examples call only `attributes()`) and found
that `logicalTableName()` forced a failure Dafny doesn't have (a version 1 context without a table
name), so they were removed. `CreateDynamoDbEncryptionBranchKeyIdSupplier` has no native
counterpart: the supplier is already an MPL `BranchKeyIdSupplier`.

§7: 1 yes (one method); 2 yes; 3 yes (`AttributeValue`); 6 yes; 9 yes (every Dafny member).

## Behavior
- The context is decoded with `SelectorContext` (the item encryptor's port of
  `ConvertContextForSelector`). A failure is the interim `DynamoDbItemEncryptorException` with
  Dafny's message; Dafny raises an MPL `AwsCryptographicMaterialProvidersException` there. Which
  kind native raises is for the error-handling run (open).
- The customer's exception propagates unchanged (Dafny passes an `Opaque` error through). Dafny
  turns a non-opaque DB-ESDK error from the supplier into "Unexpected error while getting Branch Key
  ID."; native does not (open, same run).

## Open shape questions
- Named accessors for the table and key names. `ExampleBranchKeyIdSupplier`'s Javadoc says the
  request "also carries the table name and the key attribute names"; today they are in
  `attributes()` only for a version 2 context. Options: (a) leave it, and correct that sentence in
  the example; (b) add `logicalTableName()`, `partitionKeyName()`, `sortKeyName()` as `Optional`s
  filled when the context has them (no new failure). Recommendation: (a), matching Dafny exactly.
