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
    val cmakeBuild = tasks.register("cmakeBuild") {
        group = "build"
        val build = project(":dexkit-dev").tasks.named("cmakeBuild")
        dependsOn(build)
        doLast {
            copy {
                from(project(":dexkit-dev").layout.buildDirectory.file("cmake").get())
                into(library)
                include("**/*.so", "**/*.dll", "**/*.dylib")
                eachFile {
                    path = name
                }
                includeEmptyDirs = false
            }
        }
    }
    tasks.jar { dependsOn(cmakeBuild) }
    tasks.named("run") { dependsOn(tasks.jar) }
}

evaluationDependsOn(":dexkit-dev")
