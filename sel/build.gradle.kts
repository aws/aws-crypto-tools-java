// Native (non-Dafny) Java implementation of the Structured Encryption Library,
// in software.amazon.cryptography.structuredencryption.
// Behavioral reference: DynamoDbEncryption/dafny/StructuredEncryption on
// aws-database-encryption-sdk-dynamodb `main`.
// It encrypts and signs a structure of named fields with the AWS Database Encryption SDK's
// header and footer format, calls the CMM itself, and knows nothing about DynamoDB;
// the DB-ESDK for DynamoDB (../dbesdk) depends on it.
//
// The toolchain is pinned to Java 8 so both compilation and tests prove Java 8 support.

plugins {
    `java-library`
}

group = "software.amazon.cryptography"
version = "0.1.0-SNAPSHOT"

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(8))
}

repositories {
    mavenCentral()
}

val junitVersion: String by project
val dbeVersion: String by project
val materialProvidersVersion: String by project
val archunitVersion: String by project

// Test-only oracle: the published Dafny DB-ESDK and the Dafny-compiled MPL it runs on,
// for CrossDecryptParityTest. They declare the native MPL's class names,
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

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("com.tngtech.archunit:archunit-junit5:$archunitVersion")

    dafnyOracle("software.amazon.cryptography:aws-database-encryption-sdk-dynamodb:$dbeVersion")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-serial", "-Werror"))
}

tasks.test {
    inputs.files(dafnyOracle)
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf("-Ddbesdk.dafny.classpath=" + dafnyOracle.files.joinToString(File.pathSeparator))
    })
    useJUnitPlatform {
        // The @ArchTest rules run on ArchUnit's own JUnit Platform engine.
        includeEngines("junit-jupiter", "archunit")
    }
}
