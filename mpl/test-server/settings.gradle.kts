plugins {
    // Downloads a JDK that the build needs when this machine has none.
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

dependencyResolutionManagement {
    versionCatalogs {
        create("libs") { from(files("../../gradle/libs.versions.toml")) }
    }
}

// Builds the mpl library from this repository's source, so the server tests the code in this
// checkout and not a published release. Gradle uses it for the
// software.amazon.cryptography:aws-cryptographic-material-providers dependency.
includeBuild("..")

rootProject.name = "mpl-test-server-java-native"
