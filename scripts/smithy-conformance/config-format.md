# Conformance config format

`config.toml` next to the scripts.
Every `rename`, `out_of_scope` and `deviation` entry needs a `reason`.

```toml
[smithy]
version = "1.74.1"                 # Smithy CLI release
sha256 = "6b50..."                 # of smithy-cli-linux-x86_64.zip

[[model]]                          # one per model repo
repo = "https://github.com/aws/aws-cryptographic-material-providers-library"
ref = "<full commit>"
paths = ["model/traits.smithy", "AwsCryptographyPrimitives/Model"]

[[module]]                         # one per Gradle build to check
path = "mpl"
services = ["aws.cryptography.materialProviders#AwsCryptographicMaterialProviders"]

[checks]
docs = true                        # modeled @documentation must appear in the Javadoc

[[rename]]                         # the Java name for a shape, member, or operation
shape = "ns#Shape"                 # or "ns#Shape$member", or "ns#Operation"
java = "JavaName"                  # an operation may map to "Type::method", a static method
                                   # that returns a builder with a setter per input member
reason = "..."
status = "proposed"                # accepted (default) | proposed | deferred | rejected (fix the code)

[[out_of_scope]]                   # cut a shape (and what only it reaches) from the check
shape = "ns#Operation"
reason = "not ported yet"
status = "proposed"

[[deviation]]                      # accept findings by id (fnmatch glob)
id = "member_type:materialProviders#EncryptionMaterials$plaintextDataKey"
reason = "..."
status = "accepted"
observed = "Optional<SecretBytes>" # optional pin: a different observed value reopens it
what_differs = "The model uses a blob."         # optional, for the review page
justification = "SecretBytes can be zeroed."    # optional: why we do it this way
later = "breaking"                              # optional: would switching to the model after release break callers?
later_why = "Changing the getter's type breaks callers."
example_strict = '''               # optional caller code for the review page, when
byte[] key = materials.plaintextDataKey();'''  # the generated lines can't show the change
example_ours = '''
SecretBytes key = materials.plaintextDataKey().get();'''
```

Finding ids are `<check>:<subject>`, where the subject is the short shape id (`keyStore#Foo$bar`).
