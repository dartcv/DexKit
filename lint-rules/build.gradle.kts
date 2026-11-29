import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.kotlin.jvm)
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

tasks.withType<KotlinCompile>().configureEach {
    kotlinOptions.jvmTarget = JavaVersion.VERSION_11.toString()
    kotlinOptions.languageVersion = "1.5"
}

tasks.jar {
    manifest {
        attributes("Lint-Registry-V2" to "org.luckypray.dexkit.lint.DexKitIssueRegistry")
    }
}

dependencies {
    //noinspection DifferentStdlibGradleVersion
    compileOnly(libs.kotlin.stdlib) {
        version {
            strictly(libs.versions.kotlinRequire.get())
        }
    }

    compileOnly(libs.lint.api)
    compileOnly(libs.lint.checks)

    testImplementation(libs.lint.core)
    testImplementation(libs.lint.tests)
}
