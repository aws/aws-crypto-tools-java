# Smithy conformance

Checks that the public Java API of each library here matches the Smithy models it implements.

```
python3 scripts/smithy-conformance/conform.py
```

Needs Python 3.11+, git, and a JDK 17 for Gradle.
The pinned Smithy CLI and model repos are downloaded to `~/.cache/smithy-conformance`.

Each `[[module]]` in `config.toml` is a Gradle build here, and names the model services that it implements.
The script runs that build's `javaSurface` task, which writes `build/smithy-conformance/surface.json`:
every public class, interface and enum outside an `internal` package, with its methods, fields, Javadoc and source lines.
build-logic's `java-surface` writes it from the sources, with javac, and `JavaSurfaceTest` tests it.

It exits 0 when every difference from the model is accepted in `config.toml` with a reason.
It writes `report.md`, `findings.json`, and `review.html`, a page to review each difference,
to `~/.cache/smithy-conformance/run` (`--out` to change).
`--reuse` skips rebuilding what is already there.
`--module mpl` reports and fails only on one module; CI runs one job per module.

To accept a difference, add a `[[deviation]]` with its finding id and reason; see `config-format.md`.
To record decisions made on `review.html`, export them and run
`apply_decisions.py config.toml <decisions.json>`.
`test_check.py` tests the checks: `python3 scripts/smithy-conformance/test_check.py`.
