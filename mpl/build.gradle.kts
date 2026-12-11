// Native (non-Dafny) Java implementation of the AWS Cryptographic Material Providers Library,
// with an idiomatic API in software.amazon.cryptography.materialproviders and its subpackages.
// It replaces the Dafny-based MPL as major version 2 of the same artifact, in the same packages;
// the two are not meant to share a classpath.
// Behavioral reference: the Dafny source on aws-cryptographic-material-providers-library `main`;
// the published Dafny-based MPL (`referenceMplVersion`) is the differential-test oracle.
//
// The toolchain is pinned to Java 8 so both compilation and tests prove Java 8 support.

import java.net.URI
import java.security.MessageDigest

plugins {
    `java-library`
}

group = "software.amazon.cryptography"
version = "2.0.0-SNAPSHOT"

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(8))
}

repositories {
    mavenCentral()
}

val junitVersion: String by project
val awsSdkVersion: String by project
val jacksonVersion: String by project

// The published Dafny-based MPL (this artifact's 1.x line) and its runtime dependencies, copied here by :reference-mpl.
// Kept off every compile and runtime classpath: it declares the same packages and some of the same class names as this module.
// The differential tests load it in an isolated class loader (ReferenceMpl).
val referenceMpl = layout.buildDirectory.dir("reference-mpl")
val referenceMplClasspath = CommandLineArgumentProvider {
    listOf("-Dmpl.reference.classpath=" + referenceMpl.get().asFileTree.files.sorted().joinToString(File.pathSeparator))
}

// Usage examples, written as the ESDK and DB-ESDK (and their customers) would use the library.
// They compile against the public API only; the tests run them against the in-process fake AWS endpoint.
val examples: SourceSet by sourceSets.creating {
    compileClasspath += sourceSets.main.get().output + configurations.compileClasspath.get()
    runtimeClasspath += output + compileClasspath
}
sourceSets.test {
    compileClasspath += examples.output
    runtimeClasspath += examples.output
}
// Differential tests against real AWS KMS and DynamoDB, on top of the test sources (adapter, reference oracle).
// Compiled by `build`; run only by `integrationTest`, which needs MPL_IT_PROFILE and MPL_IT_RESOURCES.
val integrationTest: SourceSet by sourceSets.creating {
    compileClasspath += sourceSets.test.get().output + sourceSets.test.get().compileClasspath
    runtimeClasspath += output + compileClasspath + sourceSets.test.get().runtimeClasspath
}

dependencies {
    // The public API takes AWS SDK clients: a KmsClient (KMS keyrings, DynamoDbKeyStore) and a DynamoDbClient (DynamoDbKeyStore).
    api(platform("software.amazon.awssdk:bom:$awsSdkVersion"))
    api("software.amazon.awssdk:kms")
    api("software.amazon.awssdk:dynamodb")
    // The base exception reads the AWS error code and request ID from an AWS SDK exception in its cause chain.
    implementation("software.amazon.awssdk:aws-core")
    // AwsErrors classifies AWS SDK exceptions with the SDK's own retry rules.
    implementation("software.amazon.awssdk:sdk-core")
    // RSA, ECDH, and PEM/DER parsing through the same BouncyCastle calls as the Dafny-based MPL.
    implementation("org.bouncycastle:bcprov-jdk18on:1.83")

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    // Reads the JSON test vectors under src/test/resources/vectors.
    testImplementation("com.fasterxml.jackson.core:jackson-databind:$jacksonVersion")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-serial", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
    dependsOn(":reference-mpl:classpath")
    inputs.dir(referenceMpl)
    jvmArgumentProviders.add(referenceMplClasspath)
}

tasks.check {
    dependsOn(integrationTest.classesTaskName)
}

tasks.register<Test>("integrationTest") {
    description = "Runs the native and the reference MPL against real AWS. Needs MPL_IT_PROFILE and MPL_IT_RESOURCES."
    group = "verification"
    testClassesDirs = integrationTest.output.classesDirs
    classpath = integrationTest.runtimeClasspath
    useJUnitPlatform()
    dependsOn(":reference-mpl:classpath")
    jvmArgumentProviders.add(referenceMplClasspath)
    val profile = System.getenv("MPL_IT_PROFILE")
    onlyIf("MPL_IT_PROFILE is set") { profile != null }
    // The default client suppliers and key store clients of both MPLs use the default credential chain.
    if (profile != null) {
        environment("AWS_PROFILE", profile)
    }
    // Real services change between runs; a cached result says nothing about them.
    outputs.upToDateWhen { false }
}

// Old (smithy-generated) API of the Dafny-based MPL, used only by the test adapter. Generated from upstream at a
// pinned commit, with packages moved under software.amazon.cryptography.oldapi; the result's SHA-256 is pinned.
val oldApiModelCommit: String by project
val oldApiModelSha256: String by project
val oldApiModelArchive = layout.buildDirectory.file("oldapi-model/$oldApiModelCommit.tar.gz")
val oldApiModelSources = layout.buildDirectory.dir("generated/sources/oldapi-model")
// Upstream directory -> paths under software/amazon/cryptography to take.
val oldApiModelPaths = mapOf(
    "AwsCryptographicMaterialProviders/runtimes/java/src/main/smithy-generated" to listOf(
        "materialproviders/model/**",
        "keystore/model/**",
        "materialproviders/IKeyring.java",
        "materialproviders/ICryptographicMaterialsManager.java",
        "materialproviders/ICryptographicMaterialsCache.java",
        "materialproviders/IClientSupplier.java",
        "materialproviders/IBranchKeyIdSupplier.java",
    ),
    "AwsCryptographyPrimitives/runtimes/java/src/main/smithy-generated" to listOf("primitives/model/**"),
)
// Model classes that need test code a later change adds; each leaves this list with that change.
val oldApiModelNotYet = listOf<String>()

val oldApiModel = tasks.register("oldApiModel") {
    description = "Generates the old-API model sources for the test adapter from the Dafny-based MPL's sources."
    inputs.property("commit", oldApiModelCommit)
    inputs.property("sha256", oldApiModelSha256)
    inputs.property("paths", oldApiModelPaths.toString() + oldApiModelNotYet)
    outputs.dir(oldApiModelSources)
    doLast {
        val archive = oldApiModelArchive.get().asFile
        if (!archive.exists()) {
            archive.parentFile.mkdirs()
            val url = "https://codeload.github.com/aws/aws-cryptographic-material-providers-library/tar.gz/$oldApiModelCommit"
            URI(url).toURL().openStream().use { input -> archive.outputStream().use { input.copyTo(it) } }
        }
        val out = oldApiModelSources.get().asFile
        delete(out)
        val top = "aws-cryptographic-material-providers-library-$oldApiModelCommit"
        oldApiModelPaths.forEach { (root, paths) ->
            val base = "$top/$root/software/amazon/cryptography/"
            copy {
                from(tarTree(resources.gzip(archive)))
                include(paths.map { base + it })
                exclude(oldApiModelNotYet.map { base + it })
                eachFile { path = "software/amazon/cryptography/oldapi/" + path.removePrefix(base) }
                includeEmptyDirs = false
                into(out)
            }
        }
        val header = Regex("^// Do not modify this file\\. This file is machine generated.*\\R", RegexOption.MULTILINE)
        val names = Regex("^((?:package|import) software\\.amazon\\.cryptography\\.)(materialproviders|keystore|primitives)([.;])", RegexOption.MULTILINE)
        val digest = MessageDigest.getInstance("SHA-256")
        out.walkTopDown().filter { it.isFile }.sortedBy { it.relativeTo(out).invariantSeparatorsPath }.forEach { file ->
            val text = names.replace(header.replace(file.readText(), ""), "$1oldapi.$2$3")
            file.writeText(text)
            digest.update(file.relativeTo(out).invariantSeparatorsPath.toByteArray())
            digest.update(text.toByteArray())
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        check(actual == oldApiModelSha256) {
            "Old-API model sources at $oldApiModelCommit hash to $actual, not oldApiModelSha256=$oldApiModelSha256 " +
                "in gradle.properties. Set it to $actual after checking that the change is intended."
        }
    }
}

sourceSets.test {
    java.srcDir(oldApiModel)
}
