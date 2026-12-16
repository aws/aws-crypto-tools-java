// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.oldapi.materialproviders;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.WeakHashMap;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * The published Dafny-based MPL, loaded in an isolated class loader, as a differential-test oracle.
 *
 * <p>The test adapter's copy of the old API lives under {@code
 * software.amazon.cryptography.oldapi}; the reference declares the same classes under {@code
 * software.amazon.cryptography}, and this module's main classes share some of those names too.
 * Reference objects are therefore reached only by reflection, and a model class maps to the class
 * of the same name with the {@code oldapi} segment added or dropped. {@link #toReference} rebuilds
 * a native model object in the reference class loader through its builder; {@link #describe}
 * renders a model object from either side as a canonical string; {@link #outcome} turns a call into
 * the described result or the thrown exception's class and message, so native and reference calls
 * compare with one assertEquals.
 *
 * <p>Values from the bootstrap class loader (ByteBuffer, String, boxed numbers) pass between the
 * sides as is. AWS SDK clients do not: each side has its own copy of the SDK classes. {@link
 * #registerTwin} names the reference-side client that {@link #toReference} substitutes for a native
 * one; see {@code ReferenceAws}.
 */
final class ReferenceMpl {

  private static final String JAR_PREFIX = "aws-cryptographic-material-providers-";
  private static final String MODEL_ROOT = "software.amazon.cryptography.";
  private static final String OLD_API_ROOT = MODEL_ROOT + "oldapi.";
  private static final String SDK_ROOT = "software.amazon.awssdk.";

  private static File jar;
  private static URLClassLoader loader;
  // Weak keys: a twin lives as long as the test holds its native value. SDK clients compare by
  // identity.
  private static final Map<Object, Object> twins = Collections.synchronizedMap(new WeakHashMap<>());

  private ReferenceMpl() {}

  static synchronized File jar() {
    initialize();
    return jar;
  }

  static synchronized ClassLoader loader() {
    initialize();
    return loader;
  }

  private static void initialize() {
    if (loader != null) {
      return;
    }
    List<URL> urls = new ArrayList<>();
    for (String path :
        System.getProperty("mpl.reference.classpath").split(File.pathSeparator, -1)) {
      File file = new File(path);
      try {
        urls.add(file.toURI().toURL());
      } catch (MalformedURLException e) {
        throw new IllegalStateException(e);
      }
      if (file.getName().startsWith(JAR_PREFIX)) {
        jar = file;
      }
    }
    Objects.requireNonNull(jar, "reference MPL jar is not on mpl.reference.classpath");
    // A null parent keeps this module's classes, some of which share the reference's names, out of
    // the lookup.
    loader = new URLClassLoader(urls.toArray(new URL[0]), null);
  }

  /** A reference {@code MaterialProviders} client built with an empty config. */
  static Object materialProviders() {
    Object config = invoke(builder("materialproviders.model.MaterialProvidersConfig"), "build");
    Object builder = invoke(null, referenceClass("materialproviders.MaterialProviders"), "builder");
    invoke(builder, "MaterialProvidersConfig", config);
    return invoke(builder, "build");
  }

  /**
   * A reference model object built from {@code setterAndValue} pairs, for values {@link
   * #toReference} cannot rebuild, such as a union holding a reference cache. Values are converted
   * with {@link #toReference}.
   */
  static Object build(String relativeName, Object... setterAndValue) {
    Object builder = builder(relativeName);
    for (int i = 0; i < setterAndValue.length; i += 2) {
      invoke(builder, (String) setterAndValue[i], toReference(setterAndValue[i + 1]));
    }
    return invoke(builder, "build");
  }

  /** A reference {@code AtomicPrimitives} client built with an empty config. */
  static Object atomicPrimitives() {
    Object config = invoke(builder("primitives.model.CryptoConfig"), "build");
    Object builder = invoke(null, referenceClass("primitives.AtomicPrimitives"), "builder");
    invoke(builder, "CryptoConfig", config);
    return invoke(builder, "build");
  }

  /**
   * A reference {@code KeyStore} client built from a native {@code KeyStoreConfig}; its clients
   * become their twins.
   */
  static Object keyStore(Object nativeConfig) {
    Object builder = invoke(null, referenceClass("keystore.KeyStore"), "builder");
    invoke(builder, "KeyStoreConfig", toReference(nativeConfig));
    return invoke(builder, "build");
  }

  /**
   * A reference-side implementation of a customer interface, such as {@code
   * materialproviders.IKeyring}. Each call records the method and the argument it received,
   * described, then runs {@code behavior}: its native result or exception is rebuilt in the
   * reference class loader and returned or thrown.
   */
  static Object customer(
      String relativeInterfaceName, List<String> received, Supplier<Object> behavior) {
    return customer(relativeInterfaceName, received, argument -> behavior.get());
  }

  /**
   * As {@link #customer(String, List, Supplier)}, with {@code behavior} given the argument rebuilt
   * as a native model value.
   */
  static Object customer(
      String relativeInterfaceName, List<String> received, Function<Object, Object> behavior) {
    Class<?> type = referenceClass(relativeInterfaceName);
    return java.lang.reflect.Proxy.newProxyInstance(
        loader(),
        new Class<?>[] {type},
        (proxy, method, args) -> {
          if (method.getDeclaringClass() == Object.class) {
            return method.invoke(behavior, args);
          }
          received.add(method.getName() + " " + describe(args == null ? null : args[0]));
          Object result;
          try {
            result = behavior.apply(args == null ? null : fromReference(args[0]));
          } catch (RuntimeException e) {
            throw (Throwable) toReference(e);
          }
          return toReference(result);
        });
  }

  /** Calls {@code method} on a reference object, converting native model arguments first. */
  static Object call(Object target, String method, Object... nativeArgs) {
    Object[] args = new Object[nativeArgs.length];
    for (int i = 0; i < args.length; i++) {
      args[i] = toReference(nativeArgs[i]);
    }
    return invoke(target, method, args);
  }

  /**
   * The described return value, "void", or "throws <class>: <message>". An OpaqueError also names
   * the class of the object it wraps.
   */
  static String outcome(Supplier<Object> call) {
    try {
      Object result = call.get();
      return result == null ? "void" : describe(result);
    } catch (RuntimeException e) {
      Throwable thrown = e instanceof ReflectiveFailure ? e.getCause() : e;
      String outcome =
          "throws " + apiName(thrown.getClass()) + ": " + withoutClassLoaders(thrown.getMessage());
      if (thrown.getClass().getSimpleName().equals("OpaqueError")) {
        Object obj = invoke(thrown, "obj");
        outcome += " [obj " + (obj == null ? "null" : apiName(obj.getClass())) + "]";
      }
      if (thrown.getClass().getSimpleName().equals("CollectionOfErrors")) {
        List<String> list = new ArrayList<>();
        for (Object element : (List<?>) invoke(thrown, "list")) {
          list.add(
              outcome(
                  () -> {
                    throw (RuntimeException) element;
                  }));
        }
        outcome += " " + list;
      }
      return outcome;
    }
  }

  // On Java 11 and later a ClassCastException's message ends with the class loaders of both
  // classes, which differ because the reference MPL runs in its own loader, for example "(A and B
  // are in unnamed module of loader java.net.URLClassLoader @3305d0d1)". Java 8 gives no such
  // clause. Both sides are compared without it.
  static String withoutClassLoaders(String message) {
    return message == null
        ? null
        : message.replaceFirst(" \\([^()]* (is|are) in [^()]*module[^()]*\\)$", "");
  }

  /** Makes {@link #toReference} return {@code referenceValue} for {@code nativeValue}. */
  static void registerTwin(Object nativeValue, Object referenceValue) {
    if (!Objects.equals(referenceValue.getClass().getClassLoader(), loader())) {
      throw new IllegalArgumentException(
          "not a reference-side value: " + referenceValue.getClass().getName());
    }
    twins.put(nativeValue, referenceValue);
  }

  /**
   * Rebuilds a native model value in the reference class loader. A value with a registered twin
   * becomes the twin; a value already in the reference class loader stays as is.
   */
  static Object toReference(Object value) {
    return rebuild(value, loader());
  }

  /**
   * Rebuilds a reference model value as the test adapter's model value of the same class name under
   * {@code oldapi}.
   */
  static Object fromReference(Object value) {
    return rebuild(value, ReferenceMpl.class.getClassLoader());
  }

  private static Object rebuild(Object value, ClassLoader target) {
    if (value == null || isShared(value)) {
      return value;
    }
    if (value instanceof Keyring && ((Keyring) value).impl() instanceof Paired) {
      return rebuild(((Keyring) value).impl(), target);
    }
    if (value instanceof CryptographicMaterialsManager
        && ((CryptographicMaterialsManager) value).impl() instanceof Paired) {
      return rebuild(((CryptographicMaterialsManager) value).impl(), target);
    }
    if (value instanceof ClientSupplier && ((ClientSupplier) value).impl() instanceof Paired) {
      return rebuild(((ClientSupplier) value).impl(), target);
    }
    if (Objects.equals(target, loader())) {
      if (value instanceof Paired) {
        return ((Paired) value).reference();
      }
      Object twin = twins.get(value);
      if (twin != null) {
        return twin;
      }
      if (Objects.equals(value.getClass().getClassLoader(), loader())) {
        return value;
      }
    }
    if (value instanceof List) {
      List<Object> converted = new ArrayList<>();
      for (Object element : (List<?>) value) {
        converted.add(rebuild(element, target));
      }
      return converted;
    }
    if (value instanceof Map) {
      Map<Object, Object> converted = new LinkedHashMap<>();
      for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
        converted.put(rebuild(entry.getKey(), target), rebuild(entry.getValue(), target));
      }
      return converted;
    }
    Class<?> type = value.getClass();
    // Each side has its own copy of the AWS SDK; its enums, such as KMS's EncryptionAlgorithmSpec,
    // map by name.
    if (type.isEnum() && type.getName().startsWith(SDK_ROOT)) {
      return enumConstant(load(type.getName(), target), ((Enum<?>) value).name());
    }
    Class<?> targetType = load(targetName(type, target), target);
    if (type.isEnum()) {
      return enumConstant(targetType, ((Enum<?>) value).name());
    }
    Object builder = invoke(null, targetType, "builder");
    // A collection's builder appends the list's description to the message; set the list afterwards
    // so it is not appended twice.
    boolean collection = type.getSimpleName().equals("CollectionOfErrors");
    Object list = null;
    for (Method accessor : accessors(type)) {
      Object field = invokeMethod(accessor, value);
      if (collection && accessor.getName().equals("list")) {
        list = rebuild(field, target);
      } else if (field != null) {
        invoke(builder, accessor.getName(), rebuild(field, target));
      }
    }
    Object built = invoke(builder, "build");
    if (collection) {
      setField(built, "list", list);
    }
    return built;
  }

  /** A canonical rendering of a model value from either class loader. */
  static String describe(Object value) {
    if (value == null) {
      return "null";
    }
    if (value instanceof ByteBuffer) {
      // Bytes [0, limit), plus every property in which the buffer differs from a freshly wrapped
      // array.
      ByteBuffer buffer = (ByteBuffer) value;
      StringBuilder hex = new StringBuilder("0x");
      for (int i = 0; i < buffer.limit(); i++) {
        hex.append(String.format("%02x", buffer.get(i)));
      }
      if (buffer.position() != 0) {
        hex.append(" position=").append(buffer.position());
      }
      if (buffer.capacity() != buffer.limit()) {
        hex.append(" capacity=").append(buffer.capacity());
      }
      if (buffer.hasArray() && buffer.arrayOffset() != 0) {
        hex.append(" arrayOffset=").append(buffer.arrayOffset());
      }
      if (buffer.isReadOnly()) {
        hex.append(" readOnly");
      }
      if (buffer.isDirect()) {
        hex.append(" direct");
      }
      return hex.toString();
    }
    if (value instanceof String) {
      return '"' + (String) value + '"';
    }
    if (value instanceof Number || value instanceof Boolean) {
      return value.toString();
    }
    if (value instanceof Enum) {
      return ((Enum<?>) value).name();
    }
    if (value instanceof List) {
      List<String> elements = new ArrayList<>();
      for (Object element : (List<?>) value) {
        elements.add(describe(element));
      }
      return elements.toString();
    }
    if (value instanceof Map) {
      Map<String, String> entries = new TreeMap<>();
      for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
        entries.put(describe(entry.getKey()), describe(entry.getValue()));
      }
      return entries.toString();
    }
    Map<String, String> fields = new TreeMap<>();
    for (Method accessor : accessors(value.getClass())) {
      fields.put(accessor.getName(), describe(invokeMethod(accessor, value)));
    }
    return value.getClass().getSimpleName() + fields;
  }

  // Only the old-API copy maps to the reference, so a main class that shares a reference name is
  // not rebuilt as it.
  private static String targetName(Class<?> type, ClassLoader target) {
    String name = type.getName();
    if (Objects.equals(target, loader())) {
      if (name.startsWith(OLD_API_ROOT)) {
        return MODEL_ROOT + name.substring(OLD_API_ROOT.length());
      }
    } else if (Objects.equals(type.getClassLoader(), loader()) && name.startsWith(MODEL_ROOT)) {
      return OLD_API_ROOT + name.substring(MODEL_ROOT.length());
    }
    throw new IllegalArgumentException("cannot rebuild " + name);
  }

  /**
   * The class name with the {@code oldapi} segment dropped, so a native outcome reads as the
   * reference's.
   */
  static String apiName(Class<?> type) {
    String name = type.getName();
    return name.startsWith(OLD_API_ROOT)
        ? MODEL_ROOT + name.substring(OLD_API_ROOT.length())
        : name;
  }

  private static boolean isShared(Object value) {
    return ((value instanceof Throwable
            && (value.getClass().getName().startsWith("java.")
                || value.getClass().getName().startsWith("javax.")))
        || value instanceof ByteBuffer
        || value instanceof String
        || value instanceof Number
        || value instanceof Boolean);
  }

  // Model accessors: public, non-static, no parameters, and not the builder plumbing.
  private static List<Method> accessors(Class<?> type) {
    List<Method> accessors = new ArrayList<>();
    for (Method method : type.getDeclaredMethods()) {
      int modifiers = method.getModifiers();
      if (Modifier.isPublic(modifiers)
          && !Modifier.isStatic(modifiers)
          && method.getParameterCount() == 0
          && method.getReturnType() != void.class
          && !method.getName().equals("toBuilder")) {
        accessors.add(method);
      }
    }
    return accessors;
  }

  private static Object builder(String relativeName) {
    return invoke(null, referenceClass(relativeName), "builder");
  }

  private static Class<?> referenceClass(String relativeName) {
    return loadReference(MODEL_ROOT + relativeName);
  }

  private static Class<?> loadReference(String name) {
    return load(name, loader());
  }

  private static Class<?> load(String name, ClassLoader classLoader) {
    try {
      return Class.forName(name, true, classLoader);
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException(e);
    }
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static Object enumConstant(Class<?> type, String name) {
    return Enum.valueOf((Class) type, name);
  }

  private static Object invoke(Object target, String method, Object... args) {
    return invoke(target, target.getClass(), method, args);
  }

  // Finds a public method by name and arity. Model classes do not overload by parameter type.
  private static Object invoke(Object target, Class<?> type, String name, Object... args) {
    for (Method method : type.getMethods()) {
      if (method.getName().equals(name) && method.getParameterCount() == args.length) {
        method.setAccessible(true);
        return invokeMethod(method, target, args);
      }
    }
    throw new IllegalArgumentException(
        "no method " + name + "/" + args.length + " on " + type.getName());
  }

  private static Object invokeMethod(Method method, Object target, Object... args) {
    try {
      method.setAccessible(true);
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      throw new ReflectiveFailure(e.getCause());
    } catch (IllegalAccessException e) {
      throw new IllegalStateException(e);
    }
  }

  private static void setField(Object target, String name, Object value) {
    try {
      java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
      field.setAccessible(true);
      field.set(target, value);
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * A native value that stands for a reference object, such as a keyring built on both sides;
   * rebuilt as that object.
   */
  interface Paired {
    Object reference();
  }

  /** Carries an exception thrown by the reference MPL so {@link #outcome} can report it. */
  private static final class ReflectiveFailure extends RuntimeException {

    private static final long serialVersionUID = 1L;

    ReflectiveFailure(Throwable cause) {
      super(cause);
    }
  }
}
