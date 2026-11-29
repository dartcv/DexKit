// Top-level build file where you can add configuration options common to all sub-projects/modules.

// Plugin versions live in gradle/libs.versions.toml. The Android and Kotlin Gradle plugins are
// put on the build classpath by the plugins block below, so no classpath entries are needed here.
buildscript {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.dokka) apply false
}

tasks.register<Delete>("clean") {
    group = "build"
    delete(rootProject.layout.buildDirectory.get())
}
