# D-158: Java 8 for the native code (mpl, sel, dbesdk main code and tests); the examples and the test servers are not Java 8
- Status: approved
- Decided: by the operator, 2026-12-16 ("The code should be Java 8 compatible so it shouldn't use Java 9 + stuff anyways"),
  corrected the same day ("The java 8 doesn't apply to the examples. It only applies to the actual dbesdk native code")
- Recorded: 2026-12-16, by the Kiro default agent, correcting the record the dbesdk-native-java agent wrote at the start of
  run 2026-12-16-2 from the assignment, which wrongly said "examples included"

## Decision
Java 8 compatibility applies to the actual native code: the libraries `mpl`, `sel` and `dbesdk`, main sources and (as main's
build already does) their tests. Nothing in those uses a Java 9+ language feature or API (records, sealed types, pattern
matching, arrow switches, `var`, text blocks, `List/Set/Map.of`, `copyOf`, `Optional.isEmpty`, `String.isBlank`,
`Stream.toList`, and the like); compile them with the Java 8 toolchain or `--release 8`, as main's scaffolds do.

It does not apply to `dbesdk/examples`: examples may use newer Java, and are not rewritten for Java 8. The examples source set
compiles against the libraries' Java 8 jars with a newer JDK toolchain (JDK 17 or 21, whichever main's build or this host
makes simplest). The two test servers (`test-server/dbesdk`, `mpl-test-server`) also stay on JDK 21 (smithy-java needs it).

## Supersedes
The first wording of this record (Java 8 "main code, tests and examples").
