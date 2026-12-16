// Native (non-Dafny) Java implementation of the AWS Database Encryption SDK for DynamoDB,
// in software.amazon.cryptography.dbencryptionsdk, the same packages as the Dafny-based DB-ESDK.
// It replaces the Dafny-based DB-ESDK as major version 5 of the same artifact;
// the two are not meant to share a classpath.
// Behavioral reference: the Dafny source on aws-database-encryption-sdk-dynamodb `main`.
// It builds on the Structured Encryption Library (../sel) and the native MPL (../mpl).
// Package boundaries mirror the Dafny source modules:
//   software.amazon.cryptography.dbencryptionsdk.dynamodb                  DynamoToStruct and beacons
//   software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms       DynamoDbEncryptionTransforms
//   software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor    DynamoDbItemEncryptor
//
// The toolchain is pinned to Java 8 so both compilation and tests prove Java 8 support.

import java.util.Properties
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

plugins {
    `java-library`
}

group = "software.amazon.cryptography"
version = "5.0.0-SNAPSHOT"

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(8))
}

repositories {
    mavenCentral()
}

val jqwikVersion: String by project
val junitVersion: String by project
val materialProvidersVersion: String by project
val awsSdkVersion: String by project
val archunitVersion: String by project
val lombokVersion: String by project
val bouncyCastleVersion: String by project
val structuredEncryptionVersion: String by project

// The usage examples in examples/, which define the public API. This source set
// compiles them against the library, and `test` depends on it, so an API change that breaks one
// fails the local checks. They are compiled only; running them needs AWS resources.
// The examples come from origin/main, plus PR #16's ManipulationUtils.java; no
// examples branch is merged into this one, so there is no errorhandling/ folder here. Each run
// compiles PR #16's errorhandling/ examples in a scratch copy outside the repository instead.
// Excluded files, each for a recorded reason:
//   GetEncryptedDataKeyDescriptionExample.java: it compiles, but two assertions compare an Optional
//     accessor with a String and can never hold; it is compiled again once origin/main's copy is fixed,
//     so this build does not vouch for an example that is wrong.
// examplesNotYet: examples that call public API the library doesn't have. Remove each entry when
// the example or the API changes; the list must be empty before this work is reviewed.
//   Basic: calls DynamoDbEncryptionTransforms.partitionQueries; the library has
//     DynamoDbTableEncryptionConfig.partitionQueries instead, and origin/main's copy is to be
//     changed to call it.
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
// The library is Java 8; the examples are not held to it, so they compile with JDK 17, which
// dbesdk-native-java.yml installs alongside 8, against the library's Java 8 classes.
tasks.named<JavaCompile>(examples.compileJavaTaskName) {
    javaCompiler.set(javaToolchains.compilerFor { languageVersion.set(JavaLanguageVersion.of(17)) })
}

dependencies {
    // The format-neutral encrypt/decrypt core this library maps DynamoDB items onto.
    api("software.amazon.cryptography:structured-encryption-library:$structuredEncryptionVersion")

    // The DynamoDB AttributeValue type the DynamoToStruct layer serializes.
    api(platform("software.amazon.awssdk:bom:$awsSdkVersion"))
    api("software.amazon.awssdk:dynamodb")
    // The enhanced client's TableSchema and attribute tags, which the enhancedclient package
    // reads to build a table's encryption configuration from an annotated bean.
    api("software.amazon.awssdk:dynamodb-enhanced")

    // The native Material Providers Library (../mpl, included in settings.gradle.kts).
    // api: callers build the MPL keyrings and key stores they use with this library. The
    // CMM calls live in StructuredEncryption; this library's MPL calls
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

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("net.jqwik:jqwik:$jqwikVersion")

    // Enforces the MPL-call confinement invariant above (architecture test).
    testImplementation("com.tngtech.archunit:archunit-junit5:$archunitVersion")

}

// The library classifies the AWS SDK exceptions that reach it (retry, throttling and error-code
// rules read from sdk-core and aws-core 2.31.48), so the dbesdk, mpl (gradle/libs.versions.toml) and test-server builds name one
// exact SDK version, and dbesdk's classpaths resolve exactly it. This pins the repository's builds,
// not a customer's: the BOM import is a platform, which a consumer's graph can still upgrade.
val checkAwsSdkVersion by tasks.registering {
    val sdkVersions = mapOf(
        "dbesdk/gradle.properties" to awsSdkVersion,
        "gradle/libs.versions.toml" to Regex("""(?m)^aws-sdk = "([^"]*)"$""")
            .find(file("../gradle/libs.versions.toml").readText())?.groupValues?.get(1),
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

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-serial", "-Werror"))
}
