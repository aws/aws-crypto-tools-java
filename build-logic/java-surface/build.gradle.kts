// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Lists a library's public Java API for the Smithy conformance check in scripts/smithy-conformance.
// crypto-tools.java-library runs it as the javaSurface task.

plugins {
    java
}

group = "software.amazon.cryptography.build"

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}
