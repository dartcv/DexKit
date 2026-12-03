import java.util.Locale
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.dokka)
    id("signing")
}

val kDocRepoName = "LuckyPray/DexKit-Doc"

val libVersion = "2.3.1-orm"
val enableInternalMetricsApi = false

// "cpp" (default) builds Core/ with CMake; "rust" builds rust/dexkit-jni with cargo-ndk.
val nativeBackend = providers.gradleProperty("dexkit.native").orElse("cpp").get()
if (nativeBackend !in listOf("cpp", "rust")) {
    throw GradleException("dexkit.native must be 'cpp' or 'rust', got '$nativeBackend'")
}
val useCpp = nativeBackend == "cpp"
val rustJniLibs = layout.buildDirectory.dir("rustJniLibs")

android {
    namespace = "org.luckypray.dexkit"
    compileSdk = 34
    ndkVersion = "26.1.10909125"

    defaultConfig {
        minSdk = 21
        targetSdk = 34

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        if (useCpp) externalNativeBuild {
            cmake {
                arguments("-DANDROID_STL=none")
                arguments("-DDEXKIT_ENABLE_INTERNAL_METRICS=${if (enableInternalMetricsApi) "ON" else "OFF"}")
                arguments("-DDEXKIT_ENABLE_INTERNAL_METRICS_API=${if (enableInternalMetricsApi) "ON" else "OFF"}")
                val flags = listOf(
                    "-funwind-tables",
                    "-fasynchronous-unwind-tables",
                    "-Qunused-arguments",
                    "-fno-rtti",
                    "-fno-exceptions",
                    "-fvisibility=hidden",
                    "-fvisibility-inlines-hidden",
                    "-Wno-unused-value",
                    "-Wno-unused-variable",
                    "-Wno-unused-command-line-argument",
                )
                cppFlags += listOf("-std=c++20") + flags
                cFlags += listOf("-std=c18") + flags
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (useCpp) externalNativeBuild {
                cmake {
                    val releaseFlags = listOf(
                        "-ffunction-sections",
                        "-fdata-sections",
                        "-Wl,--gc-sections",
                        "-Wl,--exclude-libs,ALL",
                        "-Wl,--strip-all",
                        "-Wl,-z,max-page-size=16384",
                        "-flto=full",
                    )
                    val configFlags = listOf(
                        "-Oz",
                        "-DNDEBUG"
                    ).joinToString(" ")
                    cppFlags += releaseFlags
                    cFlags += releaseFlags
                    arguments += listOf(
                        "-DCMAKE_BUILD_TYPE=Release",
                        "-DCMAKE_CXX_FLAGS_RELEASE=$configFlags",
                        "-DCMAKE_C_FLAGS_RELEASE=$configFlags",
                    )
                }
            }
            consumerProguardFiles("proguard-rules.pro")
        }

        debug {
            if (useCpp) externalNativeBuild {
                cmake {
                    arguments("-DCMAKE_CXX_FLAGS_DEBUG=-Og", "-DCMAKE_C_FLAGS_DEBUG=-Og")
                }
            }
        }

    }

    sourceSets {
        getByName("main") {
            manifest.srcFile("AndroidManifest.xml")
            java.setSrcDirs(listOf("${project(":dexkit").projectDir}/src/main/java"))
            if (enableInternalMetricsApi) {
                java.srcDir("${project(":dexkit").projectDir}/src/internalMetrics/java")
            }
            if (!useCpp) {
                jniLibs.srcDir(rustJniLibs)
            }
        }
    }

    if (useCpp) externalNativeBuild {
        cmake {
            path = file("CMakeLists.txt")
        }
    }

    buildFeatures {
        // Only the CMake build consumes a prefab package (dev.rikka.ndk.thirdparty:cxx).
        prefab = useCpp
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_11.toString()
        languageVersion = "1.5"
    }
}

dependencies {
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    implementation(libs.flatbuffers.java)
    if (useCpp) {
        implementation(libs.rikka.cxx)
    }
    //noinspection DifferentStdlibGradleVersion
    implementation(libs.kotlin.stdlib) {
        version {
            require(libs.versions.kotlinRequire.get())
        }
    }

    lintPublish(project(":lint-rules"))
}

mavenPublishing {
    coordinates("org.luckypray", "dexkit", libVersion)
    pom {
        name.set("dexkit")
        description.set("A high-performance runtime parsing library for dex implemented in C++.")
        url.set("https://github.com/LuckyPray/DexKit")
        licenses {
            // LGPL-3.0 only applies to 'Core/'
            license {
                name.set("GNU Lesser General Public License v3.0")
                url.set("https://www.gnu.org/licenses/lgpl-3.0.html")
                distribution.set("repo")
            }
            // Apache 2.0 for everything except 'Core/'
            license {
                name.set("The Apache License, Version 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("repo")
            }
        }
        developers {
            developer {
                name.set("luckypray")
                url.set("https://luckypray.org/DexKit")
            }
        }
        scm {
            connection.set("scm:git:git://github.com/LuckyPray/DexKit.git")
            developerConnection.set("scm:git:ssh://github.com/LuckyPray/DexKit.git")
            url.set("https://github.com/LuckyPray/DexKit.git")
        }
    }
    publishToMavenCentral(true)
    // The -orm fork is only published locally, which must not need release signing keys.
    if (!libVersion.endsWith("-orm")) signAllPublications()
}

if (!useCpp) {
    val rustDir = rootProject.file("rust")
    val cargoHome = System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo"
    val cargoBin = File(cargoHome, "bin")
    val cargoExe = listOf("cargo", "cargo.exe").map { File(cargoBin, it) }.find { it.isFile }
    val cargoFeatures = listOfNotNull("internal-metrics".takeIf { enableInternalMetricsApi })
    val cargoNdkBuild = tasks.register<Exec>("cargoNdkBuild") {
        group = "build"
        description = "Builds the Rust JNI library (rust/dexkit-jni) for every Android ABI with cargo-ndk."
        // Everything cargo reads for dexkit-jni, so that a Rust change rebuilds and nothing else does.
        inputs.files(fileTree(rustDir) {
            include("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml")
            include("dexkit-core/Cargo.toml", "dexkit-core/build.rs", "dexkit-core/src/**")
            include("dexkit-jni/Cargo.toml", "dexkit-jni/build.rs", "dexkit-jni/src/**")
        }).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.property("cargoFeatures", cargoFeatures)
        outputs.dir(rustJniLibs).withPropertyName("jniLibs")
        workingDir = rustDir
        // Prefer the rustup proxy so rust/rust-toolchain.toml is honored.
        environment("PATH", cargoBin.absolutePath + File.pathSeparator + System.getenv("PATH"))
        val outDir = rustJniLibs.get().asFile
        var cargoArgs = listOf(
            cargoExe?.absolutePath ?: "cargo", "ndk",
            "-t", "arm64-v8a", "-t", "armeabi-v7a", "-t", "x86", "-t", "x86_64",
            "-P", "21",
            "-o", outDir.absolutePath,
            "build", "--release", "-p", "dexkit-jni",
        )
        if (cargoFeatures.isNotEmpty()) {
            cargoArgs += listOf("--features", cargoFeatures.joinToString(","))
        }
        commandLine(cargoArgs)
        doFirst {
            // The NDK of android.ndkVersion, the one the CMake build uses.
            val ndk = (project.extensions.getByName("android") as com.android.build.gradle.BaseExtension).ndkDirectory
            environment("ANDROID_NDK_HOME", ndk.absolutePath)
            delete(outDir)
        }
    }
    tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
        dependsOn(cargoNdkBuild)
    }
}

tasks.dokkaHtml {
    dokkaSourceSets {
        named("main") {
            noAndroidSdkLink.set(true)
            noStdlibLink.set(true)
            noJdkLink.set(true)
        }
    }
}

tasks.register("updateKDoc") {
    doLast {
        val dokkaHtmlDir = layout.buildDirectory.file("dokka/html").get().asFile
        if (dokkaHtmlDir.exists()) {
            println(dokkaHtmlDir.absolutePath)
            exec {
                workingDir = dokkaHtmlDir
                val deployRepo = "https://username:${System.getenv("ACCESS_TOKEN")}@github.com/${kDocRepoName}.git"
                val userName = System.getenv("GITHUB_ACTOR")
                val userEmail = "${userName}@users.noreply.github.com"
                if (System.getProperty("os.name").lowercase(Locale.ROOT).contains("windows")) {
                    commandLine = listOf("cmd", "/c")
                } else {
                    commandLine = listOf("sh", "-c")
                }
                val gitCommand = "git init -b master " +
                        "&& git config user.name ${userName} " +
                        "&& git config user.email ${userEmail} " +
                        "&& git add . " +
                        "&& git commit -m 'Auto deploy KDoc' " +
                        "&& git push -f ${deployRepo} master:main"
                commandLine = commandLine + listOf(gitCommand)
                println(gitCommand)
            }
        }
    }
}

// :releaseSourcesJar archive contain duplicate files
tasks.register<Jar>("sourcesJar") {
    val dexkitAndroidSourceDirs = mutableListOf(
        project(":dexkit").file("src/main/java"),
    )
    if (enableInternalMetricsApi) {
        dexkitAndroidSourceDirs.add(project(":dexkit").file("src/internalMetrics/java"))
    }
    archiveBaseName.set("dexkit-android")
    archiveClassifier.set("sources")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(files(dexkitAndroidSourceDirs).asFileTree.matching {
        include("**/*.java", "**/*.kt")
    })
}
