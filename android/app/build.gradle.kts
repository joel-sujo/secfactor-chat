plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.secfactor.chat"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.secfactor.chat"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    val ciKeystoreFile = file("signing.keystore")
    signingConfigs {
        if (ciKeystoreFile.exists()) {
            create("persistentDebug") {
                storeFile = ciKeystoreFile
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")?.ifBlank { null } ?: "android"
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")?.ifBlank { null } ?: "androiddebugkey"
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")?.ifBlank { null } ?: "android"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfigs.findByName("persistentDebug")?.let { signingConfig = it }
        }
        debug {
            isDebuggable = true
            signingConfigs.findByName("persistentDebug")?.let { signingConfig = it }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
}
