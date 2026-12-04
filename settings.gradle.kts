// One Gradle wrapper for the repository. Each library is its own build, included here,
// so it keeps its own settings, toolchain, and dependencies.
rootProject.name = "aws-crypto-tools-java"

includeBuild("mpl")

// Both build on the native mpl build above (decision D-009); dbesdk includes
// structured-encryption itself as well.
includeBuild("structured-encryption")
includeBuild("dbesdk")
