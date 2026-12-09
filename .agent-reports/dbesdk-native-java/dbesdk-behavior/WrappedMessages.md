# WrappedMessages and Q9 (D-046, D-045, D-037, D-036)

Sources: D-046 (operator, 2026-12-09: "Copy the dependency's message. No need to go deeper layers.
And as an exception, dbesdk errors should have their own error message"), D-036 (no key material,
plaintext, ciphertext, encryption-context values or item key values in an exception), D-037 (no
caller relies on message text). Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a: errors carry a message
string only; message text is not part of parity (D-040, api-conventions §5), so changing a message
changes no failing input.

## 1. Converted exceptions copy one layer
Where the DB-ESDK converts a dependency's exception, its message is that exception's own
`getMessage()`, and that exception is the cause:
- `MplFailures.fromStructuredEncryption`: the StructuredEncryption exception's message.
- `MplFailures.fromMpl` (beacon key reads): the MPL exception's message.
- `MplFailures.decryptMaterialsFailure`: the StructuredEncryption exception's message; each entry of
  `failures()` copies its own attempt's message: an MPL attempt's, an AWS SDK exception's (the
  attempt itself, not the MPL exception the classifier builds from it), a caller's exception's.
- JCE failures the DB-ESDK catches: `StandardBeaconHasher.getHmac` (`GeneralSecurityException`) and
  `KeyStoreBeaconKeyProvider.sha384` (`NoSuchAlgorithmException`) copy the JCE message and keep it
  as the cause. Before this change the first prefixed it and had no cause, the second had its own
  text.
- Not a conversion: a JDK call the DB-ESDK uses as its own check (`CharsetDecoder` with `REPORT`,
  `Base64.Decoder`) fails with the DB-ESDK's own message ("Invalid UTF-8 in ..."), because the
  check is the DB-ESDK's; the JDK message ("Input length = 1") tells a caller nothing.
- Copying a DB-ESDK-internal exception's message into another DB-ESDK class
  (`DynamoToStructException` -> `InvalidItemException`) is a DB-ESDK message either way; OneErrorFormat
  removes those internal classes.

## 2. DB-ESDK exceptions have their own message
Every check the DB-ESDK makes itself throws with a message written in the DB-ESDK; a DB-ESDK exception
from a caller's component passes through unchanged (D-044), message included.

## 3. Q9: no secret in an exception
Message sites that put an item or query value into the text (ported from Dafny's messages) no longer
do; they name the attribute, beacon or part instead:
- `NumberNormalizer`: "when parsing '<number>'", "at '<rest of number>'", "The character '<c>'".
- `SelectorContext`: "literal value has unexpected value : '<value>'" (an encryption-context value).
- `CompoundBeaconAssembler`: the part value with the split character, a value matching no prefix,
  "Multiple parts ... matched prefix of <value>", "Compound Beacon value '<value>' cannot be
  constructed".
- `QueryBeaconizer`: the compared value for a non-LessThanComparable compound beacon, the BETWEEN
  bounds.
Configuration text (attribute, beacon, part names, prefixes, the split character) is not secret
and stays. So does the legend character in "Encryption Context Legend has unexpected character":
the `aws-crypto-legend` entry holds one type tag per attribute (S, N, L, B), written by the library,
not item data.

The test drives recognizable values (plaintext string and number values, partition and sort key
values, a sign-and-include (encryption context) value, the raw AES key bytes, the stored ciphertext)
through the failure paths and checks every message, `toString`, accessor, cause, suppressed
exception and `failures()` entry, at any depth, in plain text, hex and Base64.

## 4. Conflict for the operator
D-046 copies a dependency's message; when that message holds a secret (a caller's keyring that puts
one in its exception, an AWS error message), the copy carries it. The library's own messages and
accessors never add one. Options: (a) copy as is (the AWS SDK copies too); (b) redact known value
classes; (c) never copy from a caller's component. Listed in the run report; built: (a), the
approved D-046 text. The
test checks only that no accessor and no library-written message carries such a secret; it does not
pin the copy (review 1 of WrappedMessages).

## 5. Non-goals
Exception classes and kinds (OneErrorFormat); MPL and StructuredEncryption message text (they contain
no item or key values: the scans in this run found key IDs, ARNs and EC keys only).

## 6. Source pointers
`dbesdk/.../internal/mpl/MplFailures.java`, `internal/search/StandardBeaconHasher.java`,
`internal/search/KeyStoreBeaconKeyProvider.java`, `NumberNormalizer.java`, `internal/SelectorContext.java`,
`internal/search/CompoundBeaconAssembler.java`, `transforms/QueryBeaconizer.java`.
