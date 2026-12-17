pluginManagement {
    // Provides the crypto-tools.java-library plugin.
    includeBuild("../build-logic")
}

plugins {
    // Downloads a JDK that the build needs (8, 17 or 21) when this machine has none.
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

dependencyResolutionManagement {
    versionCatalogs {
        create("libs") { from(files("../gradle/libs.versions.toml")) }
    }
}

// Builds the per-test coverage listener from source for the tests.
includeBuild("../build-logic")

rootProject.name = "structured-encryption-library"

// The native MPL is a sibling build in this repository; including it
// substitutes this working tree's MPL for the aws-cryptographic-material-providers
// coordinates in build.gradle.kts.
includeBuild("../mpl")
