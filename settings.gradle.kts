pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://api.xposed.info/") }
    }
}

// The C++ product build is gone: Core/ is only the reference of rust/dexkit-diff now.
providers.gradleProperty("dexkit.native").orNull?.let {
    if (it != "rust") {
        throw GradleException(
            "dexkit.native=$it is no longer supported: DexKit builds only the Rust core. " +
                "Remove the property; the C++ core in Core/ is built only by rust/dexkit-diff."
        )
    }
}

include(":dexkit")
include(":dexkit-dev")
include(":dexkit-android")
include(":demo")
include(":main")
include(":lint-rules")
