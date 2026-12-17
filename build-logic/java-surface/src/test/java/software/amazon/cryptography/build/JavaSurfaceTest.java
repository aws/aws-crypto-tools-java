// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.build;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs JavaSurface on a few source files and reads its JSON as text: each test looks for the
 * line or lines that one rule writes.
 */
class JavaSurfaceTest {

  @TempDir static Path repo;
  static String json;

  @BeforeAll
  static void listSurface() throws IOException {
    write(
        "lib/a/Base.java",
        "package a;",
        "public abstract class Base {",
        "  /** The name. */",
        "  public String name() { return null; }",
        "}");
    write(
        "lib/a/Keyring.java",
        "package a;",
        "public final class Keyring extends Base {",
        "  public static Builder builder() { return new Builder(); }",
        "  public static final class Builder {",
        "    public Builder names(String... names) { return this; }",
        "  }",
        "  static final class Hidden {}",
        "}");
    write("lib/a/internal/Helper.java", "package a.internal;", "public final class Helper {}");
    Path out = repo.resolve("surface.json");
    JavaSurface.main(
        new String[] {
          "lib", repo.toString(), out.toString(), "", repo.resolve("lib").toString()
        });
    json = new String(Files.readAllBytes(out), StandardCharsets.UTF_8);
  }

  private static void write(String file, String... lines) throws IOException {
    Path p = repo.resolve(file);
    Files.createDirectories(p.getParent());
    Files.write(p, String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void nestedTypesAreNamedWithTheirOuterClass() {
    assertTrue(json.contains("\"output\": \"Keyring.Builder\""));
    assertTrue(json.contains("\"output_path\": \"a.Keyring.Builder\""));
  }

  @Test
  void varargsReadAsTheSourceWritesThem() {
    assertTrue(json.contains("\"String...\""));
  }

  @Test
  void inheritedGettersBelongToTheSubclass() {
    int keyring = json.indexOf("\"a.Keyring\": {");
    int builder = json.indexOf("\"a.Keyring.Builder\": {");
    int name = json.indexOf("\"docs\": \"The name.\"", keyring);
    assertTrue(keyring >= 0 && name > keyring && name < builder);
  }

  @Test
  void onlyTypesACallerCanNameAreListed() {
    assertFalse(json.contains("Hidden"));
    assertFalse(json.contains("a.internal.Helper"));
  }

  @Test
  void spansAreFromTheRepositoryRoot() {
    assertTrue(json.contains("\"file\": \"lib/a/Keyring.java\""));
  }
}
