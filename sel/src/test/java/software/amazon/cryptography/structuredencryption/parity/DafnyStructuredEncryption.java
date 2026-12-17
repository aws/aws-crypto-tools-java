// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.parity;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The published Dafny DB-ESDK's StructuredEncryption, with a Raw AES keyring from the
 * Dafny-compiled MPL, as a test oracle. Both jars declare the same class names as the native MPL
 * and this library, so they load in an isolated class loader from the {@code
 * dbesdk.dafny.classpath} system property (the {@code dafnyOracle} configuration in
 * build.gradle.kts), and every call goes through reflection.
 *
 * <p>Fields cross the boundary as {@code {typeId, value}} byte-array pairs and actions as their
 * constant names, so no Dafny type reaches the test.
 */
final class DafnyStructuredEncryption {

  private static final String MPL = "software.amazon.cryptography.materialproviders.";
  private static final String SE =
      "software.amazon.cryptography.dbencryptionsdk.structuredencryption.";

  // One loader for every test: loading the Dafny runtime is slow, and the class
  // loader holds its jars open until the JVM exits.
  private static final ClassLoader LOADER = isolatedLoader();

  private final Object client;
  private final Object cmm;

  DafnyStructuredEncryption(String keyNamespace, String keyName, byte[] wrappingKey) {
    Object mpl =
        build(
            invokeStatic(MPL + "MaterialProviders", "builder"),
            "MaterialProvidersConfig",
            build(invokeStatic(MPL + "model.MaterialProvidersConfig", "builder")));
    Object keyring =
        invoke(
            mpl,
            "CreateRawAesKeyring",
            build(
                invokeStatic(MPL + "model.CreateRawAesKeyringInput", "builder"),
                "keyNamespace",
                keyNamespace,
                "keyName",
                keyName,
                "wrappingKey",
                ByteBuffer.wrap(wrappingKey),
                "wrappingAlg",
                constant(MPL + "model.AesWrappingAlg", "ALG_AES256_GCM_IV12_TAG16")));
    cmm =
        invoke(
            mpl,
            "CreateDefaultCryptographicMaterialsManager",
            build(
                invokeStatic(
                    MPL + "model.CreateDefaultCryptographicMaterialsManagerInput", "builder"),
                "keyring",
                keyring));
    client =
        build(
            invokeStatic(SE + "StructuredEncryption", "builder"),
            "StructuredEncryptionConfig",
            build(invokeStatic(SE + "model.StructuredEncryptionConfig", "builder")));
  }

  /** EncryptStructure; {@code actions} names each field's {@code CryptoAction} constant. */
  Map<String, byte[][]> encrypt(
      String tableName,
      Map<String, byte[][]> plaintext,
      Map<String, String> actions,
      String algorithmSuiteId) {
    Map<String, Object> schema = new LinkedHashMap<>();
    actions.forEach((key, action) -> schema.put(key, constant(SE + "model.CryptoAction", action)));
    Object input =
        build(
            invokeStatic(SE + "model.EncryptStructureInput", "builder"),
            "tableName",
            tableName,
            "plaintextStructure",
            toTerminals(plaintext),
            "cryptoSchema",
            schema,
            "algorithmSuiteId",
            constant(MPL + "model.DBEAlgorithmSuiteId", algorithmSuiteId),
            "cmm",
            cmm);
    return fromTerminals(invoke(invoke(client, "EncryptStructure", input), "encryptedStructure"));
  }

  /**
   * DecryptStructure; {@code signed} fields get {@code SIGN}, every other field {@code
   * DO_NOT_SIGN}.
   */
  Map<String, byte[][]> decrypt(
      String tableName, Map<String, byte[][]> encrypted, Set<String> signed) {
    Map<String, Object> schema = new LinkedHashMap<>();
    for (String key : encrypted.keySet()) {
      schema.put(
          key,
          constant(SE + "model.AuthenticateAction", signed.contains(key) ? "SIGN" : "DO_NOT_SIGN"));
    }
    Object input =
        build(
            invokeStatic(SE + "model.DecryptStructureInput", "builder"),
            "tableName",
            tableName,
            "encryptedStructure",
            toTerminals(encrypted),
            "authenticateSchema",
            schema,
            "cmm",
            cmm);
    return fromTerminals(invoke(invoke(client, "DecryptStructure", input), "plaintextStructure"));
  }

  private static Map<String, Object> toTerminals(Map<String, byte[][]> fields) {
    Map<String, Object> out = new LinkedHashMap<>();
    fields.forEach(
        (key, field) ->
            out.put(
                key,
                build(
                    invokeStatic(SE + "model.StructuredDataTerminal", "builder"),
                    "typeId",
                    ByteBuffer.wrap(field[0]),
                    "value",
                    ByteBuffer.wrap(field[1]))));
    return out;
  }

  private static Map<String, byte[][]> fromTerminals(Object terminals) {
    Map<String, byte[][]> out = new LinkedHashMap<>();
    ((Map<?, ?>) terminals)
        .forEach(
            (key, terminal) ->
                out.put(
                    (String) key,
                    new byte[][] {
                      bytes((ByteBuffer) invoke(terminal, "typeId")),
                      bytes((ByteBuffer) invoke(terminal, "value")),
                    }));
    return out;
  }

  private static byte[] bytes(ByteBuffer buffer) {
    ByteBuffer duplicate = buffer.duplicate();
    byte[] out = new byte[duplicate.remaining()];
    duplicate.get(out);
    return out;
  }

  // Calls each setter of setterAndValue on the builder, then build().
  private static Object build(Object builder, Object... setterAndValue) {
    for (int i = 0; i < setterAndValue.length; i += 2) {
      invoke(builder, (String) setterAndValue[i], setterAndValue[i + 1]);
    }
    return invoke(builder, "build");
  }

  private static Object invokeStatic(String className, String method) {
    try {
      return Class.forName(className, true, LOADER).getMethod(method).invoke(null);
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(className + "." + method, e);
    }
  }

  private static Object constant(String enumName, String name) {
    try {
      for (Object constant : Class.forName(enumName, true, LOADER).getEnumConstants()) {
        if (((Enum<?>) constant).name().equals(name)) {
          return constant;
        }
      }
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException(enumName, e);
    }
    throw new IllegalArgumentException(enumName + " has no constant " + name);
  }

  // The one public method with this name and arity; the Dafny API has no such overloads.
  private static Object invoke(Object target, String name, Object... args) {
    for (Method method : target.getClass().getMethods()) {
      if (method.getName().equals(name) && method.getParameterCount() == args.length) {
        try {
          // Builders are non-public classes behind public interfaces.
          method.setAccessible(true);
          return method.invoke(target, args);
        } catch (InvocationTargetException e) {
          if (e.getCause() instanceof RuntimeException) {
            throw (RuntimeException) e.getCause();
          }
          throw new IllegalStateException(name, e.getCause());
        } catch (IllegalAccessException e) {
          throw new IllegalStateException(name, e);
        }
      }
    }
    throw new IllegalStateException(
        "no method " + name + "/" + args.length + " on " + target.getClass());
  }

  private static ClassLoader isolatedLoader() {
    String classpath = System.getProperty("dbesdk.dafny.classpath");
    if (classpath == null || classpath.isEmpty()) {
      throw new IllegalStateException(
          "dbesdk.dafny.classpath is not set; run the tests through Gradle");
    }
    String[] entries = classpath.split(File.pathSeparator, -1);
    URL[] urls = new URL[entries.length];
    try {
      for (int i = 0; i < entries.length; i++) {
        urls[i] = new File(entries[i]).toURI().toURL();
      }
    } catch (MalformedURLException e) {
      throw new IllegalStateException(e);
    }
    // Parent: the system loader's parent (the extension loader on Java 8, the platform loader
    // later), so only JDK classes are shared with the test.
    return new URLClassLoader(urls, ClassLoader.getSystemClassLoader().getParent());
  }
}
