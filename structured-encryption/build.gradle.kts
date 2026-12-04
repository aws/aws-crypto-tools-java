// Native (non-Dafny) Java implementation of the DB-ESDK StructuredEncryption library:
// database-agnostic encryption and signing of a structure of named fields, with the
// header and footer format of the AWS Database Encryption SDK. It calls the CMM itself
// (decision D-001) and knows nothing about DynamoDB; the DB-ESDK for DynamoDB depends on it.
// Behavioral reference: DynamoDbEncryption/dafny/StructuredEncryption in
// aws-database-encryption-sdk-dynamodb `main`. Build with a JDK 21+; no toolchain is pinned.

plugins {
    `java-library`
}

group = "software.amazon.cryptography.dbesdk"
version = "0.1.0-SNAPSHOT"

repositories {
    mavenLocal()
    mavenCentral()
}

val junitVersion: String by project
val dbeVersion: String by project
val materialProvidersVersion: String by project
val archunitVersion: String by project

// Test-only oracle: the published Dafny DB-ESDK and the Dafny-compiled MPL it runs on,
// for CrossDecryptParityTest (decision D-008). They declare the native MPL's class names,
// so they are on no classpath: the test loads them in an isolated class loader. The
// configuration opts out of the composite's substitution, so its MPL stays the
// published 1.x artifact instead of ../mpl.
val dafnyOracle: Configuration by configurations.creating {
    resolutionStrategy.useGlobalDependencySubstitutionRules.set(false)
}

dependencies {
    // The native MPL (../mpl, included in settings.gradle.kts), for the CMM this library
    // calls for materials. api: callers pass an MPL CMM in. Every MPL call stays in
    // structuredencryption.internal.mpl (ArchitectureTest).
    api("software.amazon.cryptography:aws-cryptographic-material-providers:$materialProvidersVersion")

    testImplementation("org.junit.jupiter:junit-jupiter-api:$junitVersion")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:$junitVersion")
    testImplementation("com.tngtech.archunit:archunit-junit5:$archunitVersion")

    dafnyOracle("software.amazon.cryptography:aws-database-encryption-sdk-dynamodb:$dbeVersion")
}

tasks.withType<Test>().configureEach {
    inputs.files(dafnyOracle)
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf("-Ddbesdk.dafny.classpath=" + dafnyOracle.files.joinToString(File.pathSeparator))
    })
    useJUnitPlatform {
        // The @ArchTest rules run on ArchUnit's own JUnit Platform engine.
        includeEngines("junit-jupiter", "archunit")
    }
}
