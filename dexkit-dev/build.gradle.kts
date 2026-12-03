import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("java-library")
    alias(libs.plugins.kotlin.jvm)
}

val dexkitSourceProject = project(":dexkit")

base {
    archivesName.set("dexkit-dev")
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
    // Its own target directory: :dexkit builds the same crate without internal-metrics.
    val rustTargetDir = rootProject.file("rust/target/internal-metrics")
    val rustDir = rootProject.file("rust")
    val cargoHome = System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo"
    val cargoBin = File(cargoHome, "bin")
    val cargoExe = listOf("cargo", "cargo.exe").map { File(cargoBin, it) }.find { it.isFile }
    val cargoBuildJni = tasks.register<Exec>("cargoBuildJni") {
        group = "build"
        description = "Builds the Rust JNI library (rust/dexkit-jni) with internal metrics."
        workingDir = rustDir
        // Prefer the rustup proxy so rust/rust-toolchain.toml is honored.
        environment("PATH", cargoBin.absolutePath + File.pathSeparator + System.getenv("PATH"))
        commandLine(
            cargoExe?.absolutePath ?: "cargo", "build", "--release", "-p", "dexkit-jni",
            "--features", "internal-metrics", "--target-dir", rustTargetDir.absolutePath,
        )
    }
    val copyLibrary = tasks.register("copyLibrary") {
        dependsOn(cargoBuildJni)
        doLast {
            copy {
                from(File(rustTargetDir, "release"))
                into(layout.buildDirectory.file("library").get())
                include("libdexkit.so", "libdexkit.dylib", "dexkit.dll")
                rename("dexkit.dll", "libdexkit.dll")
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
