import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("java-library")
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.gradle.cmake)
}

val dexkitSourceProject = project(":dexkit")

base {
    archivesName.set("dexkit-dev")
}

cmake {
    targets {
        create("main") {
            cmakeLists.set(dexkitSourceProject.file("src/main/cpp/CMakeLists.txt"))
            targetMachines.add(machines.host)
            generator.set(generators.ninja)
            val configFlags = listOf(
                "-O3",
                "-DNDEBUG",
            ).joinToString(" ")
            cmakeArgs.add("-DCMAKE_BUILD_TYPE=Release")
            cmakeArgs.add("-DCMAKE_CXX_FLAGS_RELEASE=$configFlags")
            cmakeArgs.add("-DCMAKE_C_FLAGS_RELEASE=$configFlags")
            cmakeArgs.add("-DDEXKIT_ENABLE_INTERNAL_METRICS=ON")
            cmakeArgs.add("-DDEXKIT_ENABLE_INTERNAL_METRICS_API=ON")
        }
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

sourceSets {
    main {
        java.setSrcDirs(listOf(
            "${dexkitSourceProject.projectDir}/src/main/java",
            "${dexkitSourceProject.projectDir}/src/internalMetrics/java",
        ))
    }
    test {
        resources.srcDir("${dexkitSourceProject.projectDir}/src/test/resources")
        java.setSrcDirs(listOf(
            "${dexkitSourceProject.projectDir}/src/test/java",
            "src/test/java",
        ))
    }
}

tasks.withType<KotlinCompile>().configureEach {
    kotlinOptions.jvmTarget = JavaVersion.VERSION_11.toString()
    kotlinOptions.languageVersion = "1.5"
    kotlinOptions.freeCompilerArgs += listOf(
        "-opt-in=kotlin.RequiresOptIn",
    )
}

tasks.test {
    systemProperty("java.library.path", "${layout.buildDirectory.file("library").get().asFile.absolutePath}")
    systemProperty("apk.path", "${layout.projectDirectory.file("apk").asFile.absolutePath}")
}

dependencies {
    implementation(libs.flatbuffers.java)
    testImplementation(libs.junit)
    testImplementation(libs.smali)
}

afterEvaluate {
    val copyLibrary = tasks.register("copyLibrary") {
        val build = tasks.named("cmakeBuild")
        dependsOn(build)
        doLast {
            copy {
                from(layout.buildDirectory.file("cmake").get())
                into(layout.buildDirectory.file("library").get())
                include("**/*.so", "**/*.dll", "**/*.dylib")
                eachFile {
                    path = name
                }
                includeEmptyDirs = false
            }
        }
    }
    tasks.jar { dependsOn(copyLibrary) }

    val copyReleaseDemo = tasks.register("copyReleaseDemo") {
        val assemble = project(":demo").tasks.named("assembleRelease")
        dependsOn(assemble)
        doLast {
            copy {
                from(project(":demo").layout.buildDirectory.file("outputs/apk/release").get())
                into("$projectDir/apk")
                include("**/*.apk")
                eachFile {
                    path = name
                }
                rename { fileName: String ->
                    fileName.replace(Regex(".*\\.apk"), "demo.apk")
                }
                includeEmptyDirs = false
            }
        }
    }
    tasks.test {
        dependsOn("${dexkitSourceProject.path}:accessFlagsFixtureDex")
        inputs.dir(dexkitSourceProject.layout.buildDirectory.dir("access-flags-fixture"))
        systemProperty("access.flags.dex.path", dexkitSourceProject.layout.buildDirectory
            .file("access-flags-fixture/classes.dex").get().asFile.absolutePath)
    }
    tasks.testClasses { dependsOn(copyReleaseDemo) }
    tasks.testClasses { dependsOn(copyLibrary) }
}

evaluationDependsOn(":demo")
