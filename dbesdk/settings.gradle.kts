rootProject.name = "dbesdk-native-java"

includeBuild("../structured-encryption")
// The native MPL. structured-encryption includes it too; naming it
// here as well makes the substitution apply to this build's own dependency on it.
includeBuild("../mpl")
