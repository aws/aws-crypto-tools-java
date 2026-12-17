// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// `./gradlew build` and `./gradlew check` at the repository root run them in every included build.
listOf("build", "check", "clean").forEach { name ->
    tasks.register(name) {
        dependsOn(gradle.includedBuilds.map { it.task(":$name") })
    }
}

// `./gradlew apiSurface` writes build/api-examples/surface.json for each library that applies
// the crypto-tools.api-surface plugin. Only mpl applies it so far.
tasks.register("apiSurface") {
    dependsOn(gradle.includedBuild("mpl").task(":apiSurface"))
}
