import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("java")
    alias(libs.plugins.kotlin.jvm)
    id("application")
}

group = "org.luckypray"
version = "1.0-SNAPSHOT"

val library = "${layout.buildDirectory.file("library").get().asFile}"
val args = listOf("-Djava.library.path=$library")

application {
    applicationDefaultJvmArgs += args
    mainClass.set("MainKt")
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

tasks.withType<KotlinCompile>().configureEach {
    kotlinOptions.jvmTarget = JavaVersion.VERSION_11.toString()
}

dependencies {
    implementation(project(":dexkit-dev"))
}


afterEvaluate {
    // The Rust JNI library with internal metrics, as :dexkit-dev builds it.
    val copyLibrary = tasks.register<Copy>("copyLibrary") {
        group = "build"
        val devLibrary = project(":dexkit-dev").tasks.named("copyLibrary")
        dependsOn(devLibrary)
        from(project(":dexkit-dev").layout.buildDirectory.dir("library"))
        into(library)
    }
    tasks.jar { dependsOn(copyLibrary) }
    tasks.named("run") { dependsOn(tasks.jar) }
}

evaluationDependsOn(":dexkit-dev")
