plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.ali.osint"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.ali.osint"
        minSdk = 26
        targetSdk = 34
        versionCode = 14
        versionName = "1.13"
    }
    buildTypes {
        release { isMinifyEnabled = false }
        debug { }
    }
    lint { checkReleaseBuilds = false; abortOnError = false }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
