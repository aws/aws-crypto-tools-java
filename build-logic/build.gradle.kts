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
}
