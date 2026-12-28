// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// The DB-ESDK test server for the native Java DB-ESDK. The commons orchestrator starts it with
// `./gradlew runServer --args=<port> -PmodelDir=<model dir>` and runs the shared DB-ESDK test
// server tests against it.
//
// The server code is generated from the test server's Smithy model in aws-crypto-tools-commons
// (dbesdk/test-server/model), passed in as -PmodelDir. This repository keeps no copy of it.
// smithy-java needs a JDK 21 or newer.

plugins {
    java
    alias(libs.plugins.smithy.base)
}

repositories {
    mavenCentral()
}

dependencies {
    smithyBuild(libs.smithy.java.codegen.plugin)
    // Lets the model build understand its smithy.protocols#rpcv2Cbor protocol trait.
    smithyBuild(libs.smithy.protocol.traits)

    implementation(libs.smithy.java.server.core)
    implementation(libs.smithy.java.server.rpcv2.cbor)
    implementation(libs.smithy.java.cbor.codec)
    runtimeOnly(libs.smithy.java.server.netty)
}

val modelDir: String = providers.gradleProperty("modelDir").orNull
    ?: throw GradleException(
        "Pass -PmodelDir=<aws-crypto-tools-commons checkout>/dbesdk/test-server/model"
    )

// The model belongs to aws-crypto-tools-commons, so the build must never reformat it.
smithy {
    format.set(false)
}

sourceSets {
    main {
        smithy {
            srcDir(modelDir)
        }
    }
}

afterEvaluate {
    val generated = smithy.getPluginProjectionPath(smithy.sourceProjection.get(), "java-codegen").get()
    sourceSets {
        main {
            java { srcDir("$generated/java") }
            resources { srcDir("$generated/resources") }
        }
    }
}

tasks.named("compileJava") { dependsOn("smithyBuild") }
tasks.named("processResources") { dependsOn("smithyBuild") }

tasks.register<JavaExec>("runServer") {
    group = "application"
    description = "Start the DB-ESDK test server on the port given as the first argument."
    mainClass.set("aws.cryptography.dbesdk.testserver.server.ServerMain")
    classpath = sourceSets["main"].runtimeClasspath
}
