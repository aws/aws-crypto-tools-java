rootProject.name = "structured-encryption-native-java"

// The native MPL is a sibling build in this repository; including it
// substitutes this working tree's MPL for the aws-cryptographic-material-providers
// coordinates below.
includeBuild("../mpl")
