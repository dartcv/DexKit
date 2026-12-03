import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("java-library")
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.gradle.cmake)
}

val enableInternalMetricsApi = providers.gradleProperty("enableInternalMetricsApi")
    .map { it.toBoolean() }
    .orElse(false)
    .get()

// "cpp" (default) builds Core/ with CMake; "rust" builds rust/dexkit-jni with cargo.
val nativeBackend = providers.gradleProperty("dexkit.native").orElse("cpp").get()
if (nativeBackend !in listOf("cpp", "rust")) {
    throw GradleException("dexkit.native must be 'cpp' or 'rust', got '$nativeBackend'")
}

// Writes every query and getter input of the tests to build/dexkit-record (Rust library only).
val recordQueries = providers.gradleProperty("dexkit.record")
    .map { it.toBoolean() }
    .orElse(false)
    .get()
if (recordQueries && nativeBackend != "rust") {
    throw GradleException("dexkit.record needs dexkit.native=rust")
}

cmake {
    targets {
        create("main") {
            cmakeLists.set(file("src/main/cpp/CMakeLists.txt"))
            targetMachines.add(machines.host)
            // use 'ninja' or 'unixMakefiles'
            generator.set(generators.ninja)
            // if you want disable jni log enable it
            // cmakeArgs.add("-DDISABLE_DEXKIT_LOG=ON")
            val configFlags = listOf(
                "-O3",
                "-DNDEBUG",
            ).joinToString(" ")
            cmakeArgs.add("-DCMAKE_BUILD_TYPE=Release")
            cmakeArgs.add("-DCMAKE_CXX_FLAGS_RELEASE=$configFlags")
            cmakeArgs.add("-DCMAKE_C_FLAGS_RELEASE=$configFlags")
            cmakeArgs.add("-DDEXKIT_ENABLE_INTERNAL_METRICS=${if (enableInternalMetricsApi) "ON" else "OFF"}")
            cmakeArgs.add("-DDEXKIT_ENABLE_INTERNAL_METRICS_API=${if (enableInternalMetricsApi) "ON" else "OFF"}")
        }
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

sourceSets {
    main {
        java {
            if (enableInternalMetricsApi) {
                srcDir("src/internalMetrics/java")
            }
        }
    }
}

tasks.register<Jar>("sourcesJar") {
    archiveClassifier.set("sources")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(sourceSets.main.get().java.srcDirs)
    include("**/*.java", "**/*.kt")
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
    // The native library is loaded at run time, not compiled against: declare it, so that a change
    // to it alone reruns the tests instead of reporting them UP-TO-DATE.
    inputs.dir(layout.buildDirectory.dir("library")).withPropertyName("nativeLibrary").optional()
    if (recordQueries) {
        val recordDir = layout.buildDirectory.dir("dexkit-record")
        environment("DEXKIT_RECORD_DIR", recordDir.get().asFile.absolutePath)
        outputs.upToDateWhen { false }
        doFirst { delete(recordDir) }
    }
}

dependencies {
    implementation(libs.flatbuffers.java)
    testImplementation(libs.junit)
    testImplementation(libs.smali)
}

afterEvaluate {
    if (nativeBackend == "rust") {
        val rustDir = rootProject.file("rust")
        val cargoHome = System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo"
        val cargoBin = File(cargoHome, "bin")
        val cargoExe = listOf("cargo", "cargo.exe").map { File(cargoBin, it) }.find { it.isFile }
        tasks.register<Exec>("cargoBuildJni") {
            group = "build"
            description = "Builds the Rust JNI library (rust/dexkit-jni)."
            workingDir = rustDir
            // Prefer the rustup proxy so rust/rust-toolchain.toml is honored.
            environment("PATH", cargoBin.absolutePath + File.pathSeparator + System.getenv("PATH"))
            var cargoArgs = listOf(cargoExe?.absolutePath ?: "cargo", "build", "--release", "-p", "dexkit-jni")
            val cargoFeatures = listOfNotNull(
                "internal-metrics".takeIf { enableInternalMetricsApi },
                "record".takeIf { recordQueries },
            )
            if (cargoFeatures.isNotEmpty()) {
                cargoArgs += listOf("--features", cargoFeatures.joinToString(","))
            }
            commandLine(cargoArgs)
        }
    }
    val copyLibrary = tasks.register("copyLibrary") {
        if (nativeBackend == "rust") {
            dependsOn(tasks.named("cargoBuildJni"))
        } else {
            dependsOn(tasks.named("cmakeBuild"))
        }
        doLast {
            if (nativeBackend == "rust") {
                copy {
                    from(rootProject.file("rust/target/release"))
                    into(layout.buildDirectory.file("library").get())
                    include("libdexkit.so", "libdexkit.dylib", "dexkit.dll")
                    rename("dexkit.dll", "libdexkit.dll")
                }
            } else {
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
    // Use the same test class files for JVM reflection and D8, without passing through R8.
    val fixtureOutput = layout.buildDirectory.dir("access-flags-fixture")
    val fixtureDex = tasks.register<JavaExec>("accessFlagsFixtureDex") {
        val compiledTests = tasks.named<JavaCompile>("compileTestJava")
        dependsOn(compiledTests)
        val classes = compiledTests.get().destinationDirectory.get().asFileTree.matching {
            include("org/luckypray/dexkit/testflags/*.class")
        }
        val android = project(":demo").extensions.getByName("android") as com.android.build.gradle.BaseExtension
        inputs.files(classes)
        outputs.dir(fixtureOutput)
        classpath = files("${android.sdkDirectory}/build-tools/${android.buildToolsVersion}/lib/d8.jar")
        mainClass.set("com.android.tools.r8.D8")
        doFirst {
            fixtureOutput.get().asFile.mkdirs()
            args = listOf("--min-api", "21", "--lib", "${android.sdkDirectory}/platforms/${android.compileSdkVersion}/android.jar",
                "--output", fixtureOutput.get().asFile.absolutePath) + classes.files.map { it.absolutePath }.sorted()
        }
    }
    tasks.test {
        dependsOn(fixtureDex)
        inputs.dir(fixtureOutput)
        systemProperty("access.flags.dex.path", fixtureOutput.get().file("classes.dex").asFile.absolutePath)
    }
    // The ORM tests search a dex built the same way and load the same classes by reflection.
    val ormFixtureOutput = layout.buildDirectory.dir("orm-fixture")
    val ormFixtureDex = tasks.register<JavaExec>("ormFixtureDex") {
        val compiledTests = tasks.named<JavaCompile>("compileTestJava")
        dependsOn(compiledTests)
        val classes = compiledTests.get().destinationDirectory.get().asFileTree.matching {
            include("org/luckypray/dexkit/ormfixture/*.class")
        }
        val android = project(":demo").extensions.getByName("android") as com.android.build.gradle.BaseExtension
        inputs.files(classes)
        outputs.dir(ormFixtureOutput)
        classpath = files("${android.sdkDirectory}/build-tools/${android.buildToolsVersion}/lib/d8.jar")
        mainClass.set("com.android.tools.r8.D8")
        doFirst {
            ormFixtureOutput.get().asFile.mkdirs()
            args = listOf("--min-api", "21", "--lib", "${android.sdkDirectory}/platforms/${android.compileSdkVersion}/android.jar",
                "--output", ormFixtureOutput.get().asFile.absolutePath) + classes.files.map { it.absolutePath }.sorted()
        }
    }
    tasks.test {
        dependsOn(ormFixtureDex)
        inputs.dir(ormFixtureOutput)
        systemProperty("orm.fixture.dex.path", ormFixtureOutput.get().file("classes.dex").asFile.absolutePath)
    }
    tasks.testClasses { dependsOn(copyReleaseDemo) }
    tasks.testClasses { dependsOn(copyLibrary) }
}

evaluationDependsOn(":demo")
