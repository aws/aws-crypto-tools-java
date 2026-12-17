// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;
import software.amazon.cryptography.structuredencryption.exceptions.StructuredEncryptionException;

/**
 * StructuredEncryption is a database-agnostic library that the DB-ESDK for DynamoDB builds on, so
 * nothing here may reach back into DynamoDB code.
 */
@AnalyzeClasses(
    packages = "software.amazon.cryptography.structuredencryption",
    importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureTest {

  @ArchTest
  static final ArchRule no_dynamodb_dependency =
      noClasses()
          .should()
          .dependOnClassesThat()
          .resideInAnyPackage(
              "software.amazon.cryptography.dbencryptionsdk.dynamodb..",
              "software.amazon.awssdk.services.dynamodb..")
          .because("StructuredEncryption knows nothing about DynamoDB");

  // One package holds every MPL call, so the CMM boundary is reviewable in one place; the base
  // exception is the one other class that names an MPL class (the rule below).
  @ArchTest
  static final ArchRule mpl_calls_are_confined_to_internal_mpl =
      noClasses()
          .that()
          .resideOutsideOfPackage("..structuredencryption.internal.mpl..")
          .and(
              DescribedPredicate.not(
                  JavaClass.Predicates.equivalentTo(StructuredEncryptionException.class)))
          .should()
          .dependOnClassesThat(mplTypesOtherThanServiceDetails())
          .because(
              "MPL access is confined to structuredencryption.internal.mpl and the base exception");

  // retryable(), errorCode() and requestId() ask the MPL exception in the cause chain, so the base
  // exception may name that one class too, and no other MPL class.
  @ArchTest
  static final ArchRule the_base_exception_reads_only_the_mpl_exception =
      noClasses()
          .that(JavaClass.Predicates.equivalentTo(StructuredEncryptionException.class))
          .should()
          .dependOnClassesThat(
              mplTypesOtherThanServiceDetails()
                  .and(
                      DescribedPredicate.not(
                          JavaClass.Predicates.equivalentTo(MaterialProvidersException.class))))
          .because(
              "StructuredEncryptionException names no MPL class but MaterialProvidersException");

  // The exceptions copy an MPL failure's service and resource, so those two value types are the
  // MPL types every package may name.
  private static DescribedPredicate<JavaClass> mplTypesOtherThanServiceDetails() {
    return JavaClass.Predicates.resideInAPackage("software.amazon.cryptography.materialproviders..")
        .and(DescribedPredicate.not(JavaClass.Predicates.assignableTo(Service.class)))
        .and(DescribedPredicate.not(JavaClass.Predicates.assignableTo(Resource.class)));
  }
}
