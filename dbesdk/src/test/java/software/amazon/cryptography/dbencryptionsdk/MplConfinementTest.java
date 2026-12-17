// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.domain.JavaCall;
import com.tngtech.archunit.core.domain.properties.HasOwner;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

/**
 * Keeps this library's MPL calls in {@code dynamodb.internal.mpl}. The CMM calls belong to
 * StructuredEncryption, which confines them itself; what remains here is key-store access for
 * beacon keys, the default CMM around a keyring, and the branch key ID supplier's response.
 *
 * <p>Public configuration types may still name MPL handle types (keyring, CMM, algorithm suite, key
 * store), because callers build those and pass them in, so the rule is on calls and constructions,
 * not on every reference.
 */
@AnalyzeClasses(
    packages = "software.amazon.cryptography.dbencryptionsdk",
    importOptions = {
      ImportOption.DoNotIncludeTests.class,
      // StructuredEncryption shares the dbencryptionsdk.* namespace and reaches this
      // build as a jar; it confines its own MPL calls (its ArchitectureTest).
      ImportOption.DoNotIncludeJars.class,
    })
class MplConfinementTest {

  @ArchTest
  static final ArchRule mpl_calls_are_confined_to_internal_mpl =
      noClasses()
          .that()
          .resideOutsideOfPackage("..dynamodb.internal.mpl..")
          .should()
          .callMethodWhere(
              JavaCall.Predicates.target(
                  HasOwner.Predicates.With.owner(
                      resideInAPackage("software.amazon.cryptography.materialproviders.."))))
          .orShould()
          .callConstructorWhere(
              JavaCall.Predicates.target(
                  HasOwner.Predicates.With.owner(
                      resideInAPackage("software.amazon.cryptography.materialproviders.."))))
          .because("every MPL call is then in one package, where the MPL boundary can be reviewed");
}
