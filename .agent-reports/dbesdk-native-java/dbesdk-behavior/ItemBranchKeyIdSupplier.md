# ItemBranchKeyIdSupplier: the DynamoDB-key branch key ID supplier

Dafny `DynamoDbEncryptionBranchKeyIdSupplier.dfy` at DB-ESDK `origin/main` 2c5c6d2e: on
`GetBranchKeyId(encryptionContext)`, `ConvertContextForSelector` (Util.dfy 81-171; behavior in
PublicItemEncryptor.md §2a), then `GetBranchKeyIdFromDdbKey(ddbKey)`, returning its branch key ID.
Errors: a context failure becomes an MPL generic error with the message; the customer's opaque
error passes through; any other DB-ESDK error from the customer becomes "Unexpected error while
getting Branch Key ID.". Native shape and differences: `../planning/item-branch-key-id-supplier-proposal.md`.
Tests in Dafny: `test/DynamoDbEncryptionBranchKeyIdSupplierTest.dfy` (encrypt and decrypt through a
hierarchical keyring with a supplier keyed on the partition value).
