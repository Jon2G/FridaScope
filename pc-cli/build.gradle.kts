plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.kotlin.plugin.serialization")
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

application {
    mainClass.set("com.fridascope.pccli.MainKt")
    applicationName = "fridascope-cli"
}

dependencies {
    implementation(project(":engine"))
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")

    testImplementation("org.jetbrains.kotlin:kotlin-test-junit:2.0.21")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}

distributions {
    main {
        contents {
            from(rootProject.file("engine/native/build-windows/Release")) {
                include("fridascope_jni.dll")
                into("lib/native")
            }
            from(rootProject.file("engine/native/build-linux")) {
                include("libfridascope_jni.so")
                into("lib/native")
            }
            from(rootProject.file("engine/native/build-macos")) {
                include("libfridascope_jni.dylib")
                into("lib/native")
            }
        }
    }
}
