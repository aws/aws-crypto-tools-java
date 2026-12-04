// The Java Language_Server for the ESDK TestServer. Generated from the single
// source-of-truth Smithy model via smithy-java SERVER codegen (Requirement 1.7).
pluginManagement {
    val smithyGradleVersion: String by settings
    plugins {
        id("software.amazon.smithy.gradle.smithy-base").version(smithyGradleVersion)
    }
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "dbesdk-test-server-java"

// The native (non-Dafny) DB-ESDK is a sibling Gradle build; include it so the
// Language_Server runs this working tree's code. It brings StructuredEncryption
// and the native MPL along; naming ../../mpl here too makes the substitution apply
// to this build's own MPL imports.
includeBuild("../../dbesdk")
includeBuild("../../mpl")
