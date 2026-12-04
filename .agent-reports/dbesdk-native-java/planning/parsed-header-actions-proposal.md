# Proposal: the shape of ParsedHeader.signedAttributeActions() (O-010)

Status: open, for the operator. Run 2026-11-30-2. The map stays as built until you choose.

## What it is

`itemencryptor.ParsedHeader.signedAttributeActions()` returns `Map<String, CryptoAction>`: every
signed attribute of the item, with the action it was encrypted under. Since O-008 the value type
is the public `structuredencryption.CryptoAction`. No example reads it. Dafny returns it as output:
`ParsedHeader.attributeActionsOnEncrypt: AttributeActions`, "The non-DO_NOTHING Crypto Actions that
were configured when this item was originally encrypted." (DB-ESDK `origin/main` 2c5c6d2e,
`DynamoDbEncryption/dafny/DynamoDbItemEncryptor/Model/DynamoDbItemEncryptor.smithy` 134-137).

## Options

(a) **Keep `Map<String, CryptoAction>`** (built now). Matches Dafny's output one to one, needs no
new type, and a caller can ask the questions a header answers (`get(name)`, iterate) with the
collection API every Java developer knows. It is the same enum the schema is configured with, so
the read side and the write side use one vocabulary. Downside: it exposes the action map that
O-010 removed from `ItemEncryptionSchema`, so the two types describe the same data differently.

(b) **A small value object**, for example `SignedAttributes` with `actionFor(String name)`
returning `Optional<CryptoAction>`, `encrypted()`, `signedOnly()`, `includedInEncryptionContext()`
as `Set<String>`. Reads closer to the schema builder's vocabulary (`encryptAndSign`, `signOnly`,
`signAndIncludeInEncryptionContext`), and the representation can change later without breaking
callers. Downside: a new public type, more surface to design and test, and no example to show
which questions customers actually ask.

## Recommendation

(a). The header is output a customer inspects, usually to debug or audit an item, and a map
keyed by attribute name is the plainest shape for that. Nothing an example does needs (b), and
(b) can still be added later as a view over the same data without removing the map. The
`ItemEncryptionSchema` asymmetry is acceptable because the schema is input built with a builder
and the header is output read with getters, which is how SDK v2 model classes split it too.
