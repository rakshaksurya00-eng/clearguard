plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.clearguard.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.clearguard.app"
        minSdk = 29 // Android 10+ required for RoleManager.ROLE_CALL_SCREENING
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"

        // Configure your HTTPS backend URL in local.properties / gradle.properties
        buildConfigField("String", "API_BASE_URL", "\"${project.findProperty("CLEARGUARD_API_URL") ?: "https://10.0.2.2:4000"}\"")
    }

    buildFeatures {
        compose = true
        buildConfig = true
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
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")

    // Networking
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
}
