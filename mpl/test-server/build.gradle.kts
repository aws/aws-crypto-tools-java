// The MPL test server for the native Java MPL. The commons orchestrator starts it with
// `./gradlew runServer --args=<port>` and runs the shared MPL test server tests against it.

plugins {
    java
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("software.amazon.cryptography:aws-cryptographic-material-providers")
    implementation(libs.jackson.cbor)
}

tasks.register<JavaExec>("runServer") {
    group = "application"
    description = "Start the MPL test server on the port given as the first argument."
    mainClass.set("aws.cryptography.mpl.testserver.server.ServerMain")
    classpath = sourceSets["main"].runtimeClasspath
}
