// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Adds the apiSurface task, which writes build/api-examples/surface.json,
// and build/api-examples/classpath.txt, the classes and jars that code calling the library needs.
// The library id is the library's directory name (mpl, esdk).

import software.amazon.cryptography.build.ApiSurfaceTask

plugins {
    java
}

val main = the<SourceSetContainer>().named("main")

val apiClasspath =
    tasks.register("apiClasspath") {
        val files = main.map { it.runtimeClasspath }
        val out = layout.buildDirectory.file("api-examples/classpath.txt")
        inputs.files(files)
        outputs.file(out)
        doLast { out.get().asFile.writeText(files.get().files.joinToString("\n") + "\n") }
    }

tasks.register<ApiSurfaceTask>("apiSurface") {
    library.convention(project.projectDir.name)
    classesDirs.from(main.map { it.output.classesDirs })
    classpath.from(main.map { it.runtimeClasspath })
    outputFile.convention(layout.buildDirectory.file("api-examples/surface.json"))
    finalizedBy(apiClasspath)
}
