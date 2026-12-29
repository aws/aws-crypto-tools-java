// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

plugins {
    `kotlin-dsl`
}

dependencies {
    implementation(libs.spotless.gradle)
    implementation(libs.errorprone.gradle)
    implementation(libs.pitest.gradle)
    implementation(libs.japicmp.gradle)
    implementation("com.google.code.gson:gson:2.11.0")

    testImplementation(platform(libs.junit.bom))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}
