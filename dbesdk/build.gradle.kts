// Native (non-Dafny) Java implementation of the DB-ESDK for DynamoDB. It builds on the
// separate StructuredEncryption library (../structured-encryption, decision D-007).
// Package boundaries mirror the Dafny source modules:
//   software.amazon.cryptography.dbencryptionsdk.dynamodb                  — DynamoToStruct + beacons
//   software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms       — DynamoDbEncryptionTransforms
//   software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor    — DynamoDbItemEncryptor core
// Behavioral parity target: the Dafny source under
// aws-database-encryption-sdk-dynamodb/DynamoDbEncryption/dafny. Build with a JDK 21+
// (set JAVA_HOME to a JDK 21 or newer); no toolchain is pinned.

import java.util.Properties
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

plugins {
    `java-library`
}

group = "software.amazon.cryptography.dbesdk"
version = "0.1.0-SNAPSHOT"

repositories {
    mavenLocal()
    mavenCentral()
}

val jqwikVersion: String by project
val junitVersion: String by project
val materialProvidersVersion: String by project
val awsSdkVersion: String by project
val archunitVersion: String by project
val lombokVersion: String by project
val bouncyCastleVersion: String by project

// The usage examples in examples/ (decision D-010: they define the public API). This source set
// compiles them against the library, and `test` depends on it, so an API change that breaks one
// fails the local checks. They are compiled only; running them needs AWS resources.
// The examples come from origin/main, plus PR #16's ManipulationUtils.java (decision D-026); no
// examples branch is merged into this one, so there is no errorhandling/ folder here. Each run
// compiles PR #16's errorhandling/ examples in a scratch copy outside the repository instead.
// Excluded files, each for a recorded reason:
//   GetEncryptedDataKeyDescriptionExample.java: it compiles, but two assertions compare an Optional
//     accessor with a String and can never hold; it is compiled again once origin/main's copy is fixed,
//     so this build does not vouch for an example that is wrong.
// examplesNotYet: examples that call public API not implemented yet. Remove each entry when its
// API lands; the list must be empty before this work is reviewed.
//   Basic: beacon partitions (StandardBeacon.numberOfPartitions,
//     BeaconConfig.maximumNumberOfPartitions, DynamoDbEncryptionTransforms.partitionQueries).
val examplesNotYet = listOf(
    "**/examples/searchableencryption/BasicSearchableEncryptionExample.java",
)
val examples: SourceSet by sourceSets.creating {
    java {
        setSrcDirs(listOf("examples/src/main/java"))
        exclude(
            "**/examples/GetEncryptedDataKeyDescriptionExample.java",
        )
        exclude(examplesNotYet)
    }
    compileClasspath += sourceSets.main.get().output + configurations.compileClasspath.get()
    runtimeClasspath += output + compileClasspath
}

dependencies {
    // The format-neutral encrypt/decrypt core this library maps DynamoDB items onto.
    api("software.amazon.cryptography.dbesdk:structured-encryption-native-java:$version")

    // The DynamoDB AttributeValue type the DynamoToStruct layer serializes.
    api(platform("software.amazon.awssdk:bom:$awsSdkVersion"))
    api("software.amazon.awssdk:dynamodb")
    // The enhanced client's TableSchema and attribute tags, which the enhancedclient package
    // reads to build a table's encryption configuration from an annotated bean.
    api("software.amazon.awssdk:dynamodb-enhanced")

    // The native Material Providers Library (../mpl, included in settings.gradle.kts;
    // decision D-009). api: callers build the MPL keyrings and key stores they use with
    // this library. The CMM calls live in StructuredEncryption; this library's MPL calls
    // (key-store getBeaconKey, the default CMM around a keyring, the branch key ID
    // response) are confined to dynamodb.internal.mpl (MplConfinementTest).
    api("software.amazon.cryptography:aws-cryptographic-material-providers:$materialProvidersVersion")

    // What the examples use beyond the library: STS for the client-supplier example, Bouncy
    // Castle's PEM reader for the RSA key files, and Lombok for the Lombok bean example.
    "examplesImplementation"(platform("software.amazon.awssdk:bom:$awsSdkVersion"))
    "examplesImplementation"("software.amazon.awssdk:sts")
    "examplesImplementation"("org.bouncycastle:bcprov-jdk18on:$bouncyCastleVersion")
    "examplesCompileOnly"("org.projectlombok:lombok:$lombokVersion")
    "examplesAnnotationProcessor"("org.projectlombok:lombok:$lombokVersion")

    testImplementation("net.jqwik:jqwik:$jqwikVersion")
    testImplementation("org.junit.jupiter:junit-jupiter-api:$junitVersion")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:$junitVersion")

    // Enforces the MPL-call confinement invariant above (architecture test).
    testImplementation("com.tngtech.archunit:archunit-junit5:$archunitVersion")

}

// The library classifies the AWS SDK exceptions that reach it (retry, throttling and error-code
// rules read from sdk-core and aws-core 2.31.48), so the dbesdk, mpl and test-server builds name one
// exact SDK version, and dbesdk's classpaths resolve exactly it. This pins the repository's builds,
// not a customer's: the BOM import is a platform, which a consumer's graph can still upgrade.
val checkAwsSdkVersion by tasks.registering {
    val sdkVersions = mapOf(
        "dbesdk/gradle.properties" to awsSdkVersion,
        "mpl/gradle.properties" to Properties().apply {
            file("../mpl/gradle.properties").reader().use { load(it) }
        }.getProperty("awsSdkVersion"),
        "test-server/dbesdk/gradle.properties" to Properties().apply {
            file("../test-server/dbesdk/gradle.properties").reader().use { load(it) }
        }.getProperty("awsSdkVersion"),
    )
    doLast {
        for ((source, version) in sdkVersions) {
            if (version == null || !Regex("""\d+\.\d+\.\d+""").matches(version)) {
                throw GradleException("awsSdkVersion in $source must be an exact major.minor.patch version, not $version")
            }
            if (version != awsSdkVersion) {
                throw GradleException("awsSdkVersion is $version in $source but $awsSdkVersion in dbesdk/gradle.properties")
            }
        }
        for (name in listOf("runtimeClasspath", "testRuntimeClasspath", "examplesRuntimeClasspath")) {
            configurations.getByName(name).incoming.resolutionResult.allComponents
                .mapNotNull { it.id as? ModuleComponentIdentifier }
                .filter { it.group == "software.amazon.awssdk" && it.version != awsSdkVersion }
                .forEach { throw GradleException("$name resolves ${it.displayName}, not $awsSdkVersion") }
        }
    }
}

tasks.test { dependsOn(tasks.named("examplesClasses"), checkAwsSdkVersion) }

tasks.withType<Test>().configureEach {
    useJUnitPlatform {
        // archunit: the @ArchTest MPL-confinement rule runs on ArchUnit's own
        // JUnit Platform engine, so it must be listed or the rule never executes.
        includeEngines("jqwik", "junit-jupiter", "archunit")
    }
}
