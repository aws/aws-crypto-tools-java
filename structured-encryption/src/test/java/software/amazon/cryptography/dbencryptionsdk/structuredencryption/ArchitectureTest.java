package software.amazon.cryptography.dbencryptionsdk.structuredencryption;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

/**
 * StructuredEncryption is a database-agnostic library (decision D-001) that the DB-ESDK
 * for DynamoDB builds on, so nothing here may reach back into DynamoDB code.
 */
@AnalyzeClasses(
  packages = "software.amazon.cryptography.dbencryptionsdk.structuredencryption",
  importOptions = ImportOption.DoNotIncludeTests.class
)
class ArchitectureTest {

  @ArchTest
  static final ArchRule no_dynamodb_dependency = noClasses()
    .should()
    .dependOnClassesThat()
    .resideInAnyPackage(
      "software.amazon.cryptography.dbencryptionsdk.dynamodb..",
      "software.amazon.awssdk.services.dynamodb.."
    )
    .because("StructuredEncryption knows nothing about DynamoDB (D-001)");

  // One package holds every MPL call, so the CMM boundary is reviewable in one place.
  @ArchTest
  static final ArchRule mpl_calls_are_confined_to_internal_mpl = noClasses()
    .that()
    .resideOutsideOfPackage("..structuredencryption.internal.mpl..")
    .should()
    .dependOnClassesThat(mplTypesOtherThanServiceDetails())
    .because("MPL access is confined to structuredencryption.internal.mpl");

  // The exceptions copy an MPL failure's service and resource, so those two value types are the
  // MPL types every package may name.
  private static DescribedPredicate<JavaClass> mplTypesOtherThanServiceDetails() {
    return JavaClass.Predicates
      .resideInAPackage("software.amazon.cryptography.materialproviders..")
      .and(DescribedPredicate.not(JavaClass.Predicates.assignableTo(Service.class)))
      .and(DescribedPredicate.not(JavaClass.Predicates.assignableTo(Resource.class)));
  }
}
