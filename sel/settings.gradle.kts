rootProject.name = "structured-encryption-library"

// The native MPL is a sibling build in this repository; including it
// substitutes this working tree's MPL for the aws-cryptographic-material-providers
// coordinates in build.gradle.kts.
includeBuild("../mpl")
