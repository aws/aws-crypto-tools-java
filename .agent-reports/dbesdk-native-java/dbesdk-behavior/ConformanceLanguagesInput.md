# ConformanceLanguagesInput — Behavior Spec (a `languages` input on the conformance workflow's manual dispatch)

> Read 2026-12-17 against commons `origin/dbesdk-native-java-unverified` `9f7c2ad7`
> (`.github/workflows/dbesdk-test-server-reusable.yml`).

## 0. Why
The conformance run for 6a86fd76 (run 50170208405) failed before any test: commons `server-config.json` points the
Dafny `java`, `rust` and `net` entries at DB-ESDK branch `huaye/dbesdk-test-server-edk-description`, which no longer
exists ("fatal: Remote branch huaye/dbesdk-test-server-edk-description not found in upstream origin"). DB-ESDK main's
server feature-configs do not declare `edk-description`, so pointing them back at main also needs a DB-ESDK change.
Both are the operator's (commons and DB-ESDK are read-only here).

## 1. Change
`.github/workflows/dbesdk-native-conformance.yml`: `workflow_dispatch` gets a `languages` string input (default
empty), passed to the reusable workflow's existing `languages` input ("Comma-separated languages to launch ... Empty
launches every configured language"). Push and pull-request runs pass the empty string, so they are unchanged.
A manual dispatch with `languages=java-native` runs the native server against itself.

## 2. Non-goals
No library or test-server code; no change to which pairs a push run tests.
