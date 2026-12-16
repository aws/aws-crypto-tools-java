rootProject.name = "aws-database-encryption-sdk-dynamodb"

includeBuild("../sel")
// The native MPL. sel includes it too; naming it here as well makes the
// substitution apply to this build's own dependency on it.
includeBuild("../mpl")
