// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.build;

import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.PackageElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.type.WildcardType;
import javax.lang.model.util.Elements;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Lists the public API of a library's Java sources as JSON, for scripts/smithy-conformance.
 *
 * <p>Usage: {@code JavaSurface <module> <repo root> <out.json> <classpath> <source dir>...}
 *
 * <p>javac parses and type-checks the sources against the classpath, so every type in a signature
 * resolves to the type that the code really uses. A type is listed when a caller can name it: it
 * is public, every class around it is public, and no package in its name is called {@code
 * internal}. Each listed type records its kind, supertypes, Javadoc, public
 * constructors, methods and fields, enum constants, and the file and lines that declare each.
 * Methods include the public ones it inherits from other listed types. Classes and enums go under
 * {@code types}, interfaces under {@code interfaces}, each keyed by qualified name.
 */
public final class JavaSurface {

  private final Path repo;
  private final Trees trees;
  private final Elements elements;
  private final Map<String, Object> types = new TreeMap<>();
  private final Map<String, Object> interfaces = new TreeMap<>();

  private JavaSurface(Path repo, JavacTask task) {
    this.repo = repo;
    this.trees = Trees.instance(task);
    this.elements = task.getElements();
  }

  public static void main(String[] args) throws IOException {
    if (args.length < 5) {
      throw new IllegalArgumentException(
          "usage: JavaSurface <module> <repo root> <out.json> <classpath> <source dir>...");
    }
    Path repo = Paths.get(args[1]).toRealPath();
    Path out = Paths.get(args[2]);
    List<Path> sources = new ArrayList<>();
    for (String dir : Arrays.asList(args).subList(4, args.length)) {
      if (Files.isDirectory(Paths.get(dir))) {
        try (Stream<Path> files = Files.walk(Paths.get(dir))) {
          files.filter(p -> p.toString().endsWith(".java")).sorted().forEach(sources::add);
        }
      }
    }
    Map<String, Object> surface = new TreeMap<>();
    surface.put("module", args[0]);
    surface.put("language", "java");
    if (sources.isEmpty()) {
      surface.put("types", new TreeMap<>());
      surface.put("interfaces", new TreeMap<>());
    } else {
      read(repo, args[3], sources, surface);
    }
    Files.createDirectories(out.toAbsolutePath().getParent());
    Files.write(out, (Json.write(surface) + "\n").getBytes(StandardCharsets.UTF_8));
  }

  private static void read(Path repo, String classpath, List<Path> sources, Map<String, Object> out)
      throws IOException {
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager files =
        javac.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
      List<String> options =
          Arrays.asList("-proc:none", "-implicit:none", "-Xlint:none", "-classpath", classpath);
      JavacTask task =
          (JavacTask)
              javac.getTask(
                  null,
                  files,
                  diagnostics,
                  options,
                  null,
                  files.getJavaFileObjectsFromPaths(sources));
      Iterable<? extends CompilationUnitTree> units = task.parse();
      task.analyze();
      List<String> errors =
          diagnostics.getDiagnostics().stream()
              .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
              .map(d -> d.toString())
              .collect(Collectors.toList());
      // A signature with a type that javac could not resolve would be listed wrong.
      if (!errors.isEmpty()) {
        throw new IllegalStateException("javac failed:\n" + String.join("\n", errors));
      }
      JavaSurface surface = new JavaSurface(repo, task);
      for (CompilationUnitTree unit : units) {
        for (Tree decl : unit.getTypeDecls()) {
          Element e = surface.trees.getElement(TreePath.getPath(unit, decl));
          if (e instanceof TypeElement) {
            surface.visit((TypeElement) e);
          }
        }
      }
      out.put("types", surface.types);
      out.put("interfaces", surface.interfaces);
    }
  }

  private void visit(TypeElement type) {
    if (!callerCanName(type)) {
      return;
    }
    record(type);
    for (Element e : type.getEnclosedElements()) {
      if (e instanceof TypeElement) {
        visit((TypeElement) e);
      }
    }
  }

  private boolean callerCanName(TypeElement type) {
    for (Element e = type; e instanceof TypeElement; e = e.getEnclosingElement()) {
      if (!e.getModifiers().contains(Modifier.PUBLIC)) {
        return false;
      }
    }
    String pkg = elements.getPackageOf(type).getQualifiedName().toString();
    return !Arrays.asList(pkg.split("\\.")).contains("internal");
  }

  private void record(TypeElement type) {
    Map<String, Object> rec = new TreeMap<>();
    String qualified = type.getQualifiedName().toString();
    rec.put("name", type.getSimpleName().toString());
    rec.put("paths", Arrays.asList(qualified));
    rec.put("kind", kind(type.getKind()));
    rec.put("docs", docs(type));
    rec.put("span", span(type));
    List<String> supertypes = new ArrayList<>();
    if (type.getSuperclass().getKind() == TypeKind.DECLARED) {
      String superclass = render(type.getSuperclass());
      if (!superclass.equals("Object") && !superclass.startsWith("Enum<")) {
        supertypes.add(superclass);
      }
    }
    type.getInterfaces().forEach(i -> supertypes.add(render(i)));
    rec.put("supertypes", supertypes);

    List<Object> methods = new ArrayList<>();
    List<Object> constructors = new ArrayList<>();
    List<Object> fields = new ArrayList<>();
    Map<String, Object> fieldSpans = new TreeMap<>();
    List<Object> constants = new ArrayList<>();
    for (Element e : type.getEnclosedElements()) {
      if (e.getKind() == ElementKind.ENUM_CONSTANT) {
        Map<String, Object> c = new TreeMap<>();
        c.put("name", e.getSimpleName().toString());
        c.put("docs", docs(e));
        c.put("span", span(e));
        constants.add(c);
      } else if (e.getKind() == ElementKind.CONSTRUCTOR && isPublic(e)) {
        constructors.add(method((ExecutableElement) e));
      } else if (e.getKind() == ElementKind.FIELD
          && isPublic(e)
          && !e.getModifiers().contains(Modifier.STATIC)) {
        fields.add(Arrays.asList(e.getSimpleName().toString(), render(e.asType())));
        fieldSpans.put(e.getSimpleName().toString(), span(e));
      }
    }
    // Inherited methods count too: a getter on a public base class is a getter of this type.
    for (Element e : elements.getAllMembers(type)) {
      if (e.getKind() == ElementKind.METHOD && isPublic(e) && declaredInSources(e)) {
        if (elements.getOrigin(e) == Elements.Origin.EXPLICIT) {
          methods.add(method((ExecutableElement) e));
        }
      }
    }
    rec.put("methods", methods);
    rec.put("constructors", constructors);
    rec.put("public_fields", fields);
    rec.put("field_spans", fieldSpans);
    rec.put("constants", constants);
    (type.getKind() == ElementKind.INTERFACE ? interfaces : types).put(qualified, rec);
  }

  // A method from the JDK, such as Object.toString or Throwable.getMessage, is not this library's
  // API.
  private boolean declaredInSources(Element e) {
    return trees.getPath(e) != null;
  }

  private Map<String, Object> method(ExecutableElement m) {
    Map<String, Object> rec = new TreeMap<>();
    rec.put("name", m.getKind() == ElementKind.CONSTRUCTOR ? "<init>" : m.getSimpleName().toString());
    rec.put("static", m.getModifiers().contains(Modifier.STATIC));
    rec.put("varargs", m.isVarArgs());
    List<Object> inputs = new ArrayList<>();
    List<? extends VariableElement> params = m.getParameters();
    for (int i = 0; i < params.size(); i++) {
      VariableElement p = params.get(i);
      String t = render(p.asType());
      if (m.isVarArgs() && i == params.size() - 1 && t.endsWith("[]")) {
        t = t.substring(0, t.length() - 2) + "...";
      }
      inputs.add(Arrays.asList(p.getSimpleName().toString(), t));
    }
    rec.put("inputs", inputs);
    rec.put("output", render(m.getReturnType()));
    rec.put("output_path", outputPath(m.getReturnType()));
    rec.put("docs", docs(m));
    rec.put("span", span(m));
    return rec;
  }

  /** The qualified name of the type a method returns, when that is a class or interface. */
  private static Object outputPath(TypeMirror t) {
    if (t.getKind() != TypeKind.DECLARED) {
      return null;
    }
    return ((TypeElement) ((DeclaredType) t).asElement()).getQualifiedName().toString();
  }

  private static boolean isPublic(Element e) {
    return e.getModifiers().contains(Modifier.PUBLIC);
  }

  private static String kind(ElementKind k) {
    switch (k) {
      case INTERFACE:
        return "interface";
      case ENUM:
        return "enum";
      case ANNOTATION_TYPE:
        return "annotation";
      default:
        return "class";
    }
  }

  private String docs(Element e) {
    String d = elements.getDocComment(e);
    return d == null ? "" : d.trim();
  }

  /** The file, from the repository root, and the lines that declare {@code e}; null if none. */
  private Object span(Element e) {
    TreePath path = trees.getPath(e);
    if (path == null) {
      return null;
    }
    CompilationUnitTree unit = path.getCompilationUnit();
    SourcePositions positions = trees.getSourcePositions();
    long start = positions.getStartPosition(unit, path.getLeaf());
    long end = positions.getEndPosition(unit, path.getLeaf());
    Path file = Paths.get(unit.getSourceFile().toUri());
    Map<String, Object> span = new TreeMap<>();
    try {
      span.put("file", repo.relativize(file.toRealPath()).toString());
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
    span.put("line", unit.getLineMap().getLineNumber(start));
    span.put("end_line", unit.getLineMap().getLineNumber(end));
    return span;
  }

  /**
   * A type as the source would write it, with simple names: {@code List<String>}, {@code byte[]},
   * {@code RawAesKeyring.Builder}.
   */
  static String render(TypeMirror t) {
    switch (t.getKind()) {
      case DECLARED:
        DeclaredType d = (DeclaredType) t;
        StringBuilder name = new StringBuilder(nestedName(d.asElement()));
        if (!d.getTypeArguments().isEmpty()) {
          name.append(
              d.getTypeArguments().stream()
                  .map(JavaSurface::render)
                  .collect(Collectors.joining(", ", "<", ">")));
        }
        return name.toString();
      case ARRAY:
        return render(((ArrayType) t).getComponentType()) + "[]";
      case WILDCARD:
        WildcardType w = (WildcardType) t;
        if (w.getExtendsBound() != null) {
          return "? extends " + render(w.getExtendsBound());
        }
        if (w.getSuperBound() != null) {
          return "? super " + render(w.getSuperBound());
        }
        return "?";
      default:
        return t.toString();
    }
  }

  private static String nestedName(Element e) {
    String name = e.getSimpleName().toString();
    Element outer = e.getEnclosingElement();
    return outer instanceof PackageElement ? name : nestedName(outer) + "." + name;
  }
}
