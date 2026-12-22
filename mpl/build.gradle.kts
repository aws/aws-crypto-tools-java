// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Native (non-Dafny) Java implementation of the AWS Cryptographic Material Providers Library,
// with an idiomatic API in software.amazon.cryptography.materialproviders and software.amazon.cryptography.keystore.
// It replaces the Dafny-based MPL as major version 2 of the same artifact, in the same packages;
// the two are not meant to share a classpath.
// Behavioral reference: the Dafny source on aws-cryptographic-material-providers-library `main`.

plugins {
    id("crypto-tools.java-library")
    id("crypto-tools.api-surface")
}

group = "software.amazon.cryptography"
version = "2.0.0-SNAPSHOT"

dependencies {
    implementation(platform(libs.aws.sdk.bom))
    // The base exception reads the AWS error code and request ID from an AWS SDK exception in its cause chain.
    implementation("software.amazon.awssdk:aws-core")
}
