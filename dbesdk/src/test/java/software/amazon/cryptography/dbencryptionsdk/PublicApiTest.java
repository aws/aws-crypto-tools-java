// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.codeUnits;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.fields;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaCodeUnit;
import com.tngtech.archunit.core.domain.JavaField;
import com.tngtech.archunit.core.domain.JavaMember;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.domain.JavaType;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Keeps the types of {@code internal} packages, this library's and StructuredEncryption's, out of
 * the public API: a customer who could call a method that takes or returns one would depend on a
 * type that can change in any release.
 */
@AnalyzeClasses(
    packages = "software.amazon.cryptography.dbencryptionsdk",
    importOptions = {ImportOption.DoNotIncludeTests.class, ImportOption.DoNotIncludeJars.class})
class PublicApiTest {

  @ArchTest
  static final ArchRule public_methods_and_constructors_name_no_internal_type =
      codeUnits()
          .that()
          .areDeclaredInClassesThat()
          .arePublic()
          .and()
          .areDeclaredInClassesThat()
          .resideOutsideOfPackage("..internal..")
          .should(
              new ArchCondition<JavaCodeUnit>("name no type from an internal package") {
                @Override
                public void check(JavaCodeUnit codeUnit, ConditionEvents events) {
                  if (!isCallerVisible(codeUnit)) {
                    return;
                  }
                  List<JavaType> signature = new ArrayList<>(codeUnit.getParameterTypes());
                  signature.add(codeUnit.getReturnType());
                  signature.addAll(codeUnit.getThrowsClause().getTypes());
                  for (JavaType type : signature) {
                    reportInternalTypes(codeUnit, type, events);
                  }
                }
              });

  @ArchTest
  static final ArchRule public_fields_name_no_internal_type =
      fields()
          .that()
          .areDeclaredInClassesThat()
          .arePublic()
          .and()
          .areDeclaredInClassesThat()
          .resideOutsideOfPackage("..internal..")
          .should(
              new ArchCondition<JavaField>("name no type from an internal package") {
                @Override
                public void check(JavaField field, ConditionEvents events) {
                  if (isCallerVisible(field)) {
                    reportInternalTypes(field, field.getType(), events);
                  }
                }
              });

  // A public class that extends or implements an internal type exposes that type and every member
  // it inherits from it, which the member rules above don't see: they read only declared members.
  @ArchTest
  static final ArchRule public_classes_extend_and_implement_no_internal_type =
      classes()
          .that()
          .arePublic()
          .and()
          .resideOutsideOfPackage("..internal..")
          .should(
              new ArchCondition<JavaClass>(
                  "extend and implement no type from an internal package") {
                @Override
                public void check(JavaClass javaClass, ConditionEvents events) {
                  List<JavaClass> supertypes = new ArrayList<>(javaClass.getRawInterfaces());
                  javaClass.getRawSuperclass().ifPresent(supertypes::add);
                  for (JavaClass supertype : supertypes) {
                    if (isInternal(supertype)) {
                      events.add(
                          SimpleConditionEvent.violated(
                              javaClass,
                              javaClass.getName()
                                  + " extends or implements "
                                  + supertype.getName()));
                    }
                  }
                }
              });

  private static boolean isCallerVisible(JavaMember member) {
    Set<JavaModifier> modifiers = member.getModifiers();
    return modifiers.contains(JavaModifier.PUBLIC) || modifiers.contains(JavaModifier.PROTECTED);
  }

  private static void reportInternalTypes(
      JavaMember member, JavaType type, ConditionEvents events) {
    for (JavaClass involved : type.getAllInvolvedRawTypes()) {
      if (isInternal(involved)) {
        events.add(
            SimpleConditionEvent.violated(
                member, member.getFullName() + " names " + involved.getName()));
      }
    }
  }

  // The same test as resideOutsideOfPackage("..internal.."): a whole package segment named
  // internal, not a name that only contains it.
  private static boolean isInternal(JavaClass javaClass) {
    return ("." + javaClass.getPackageName() + ".").contains(".internal.");
  }
}
