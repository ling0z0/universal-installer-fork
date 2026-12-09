android {
    namespace = "app.pwhs.universalinstaller"
    compileSdk {
        version = release(libs.versions.compileSdk.get().toInt()) {
            minorApiLevel = 0
        }
    }

    defaultConfig {
        applicationId = "app.universalinstaller"
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        versionCode = 51
        versionName = "2.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // [CI] 通过 -PabiFilter=<abi[,abi...]> 或 -PabiFilter=all 控制 ABI：
        //  - 传具体 ABI：只产出该架构 APK（关闭 splits，用 ndk.abiFilters 过滤）
        //  - 不传 / 传 all：交给下方 splits（产出单架构包 + universal）
        val abiFilter = (findProperty("abiFilter") as String?)?.trim().orEmpty()
        if (abiFilter.isNotEmpty() && !abiFilter.equals("all", ignoreCase = true)) {
            ndk {
                abiFilters += abiFilter.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            }
        }
    }

    // [CI] 仅在未指定具体 ABI 时启用 splits；指定了具体 ABI 时由 ndk.abiFilters 过滤，
    // 这里必须关闭，否则 Gradle 会同时按 splits 拆分并产出 universal。
    splits {
        abi {
            val abiFilter = (findProperty("abiFilter") as String?)?.trim().orEmpty()
            val useSplits = abiFilter.isEmpty() || abiFilter.equals("all", ignoreCase = true)
            isEnable = useSplits
            reset()
            // 默认只保留 arm64-v8a / armeabi-v7a / x86_64；如需 x86 自行加进列表
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    // Load signing config from key.properties (CI/CD)
    val keyPropertiesFile = rootProject.file("key.properties")
    val useReleaseKeystore = keyPropertiesFile.exists()

    if (useReleaseKeystore) {
        val keyProperties = Properties().apply {
            load(keyPropertiesFile.inputStream())
        }
        signingConfigs {
            create("release") {
                storeFile = rootProject.file(keyProperties["storeFile"] as String)
                storePassword = keyProperties["storePassword"] as String
                keyAlias = keyProperties["keyAlias"] as String
                keyPassword = keyProperties["keyPassword"] as String
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (useReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    // Both flavors ship the same installer backends — libsu for Root alongside Shizuku and the
    // default system installer. The dimension exists purely to keep Google's proprietary
    // Analytics/Crashlytics libraries out of the build we publish as open source. (An earlier
    // store/full split over libsu was removed for unrelated reasons; this is not that split.)
    flavorDimensions += "distribution"
    productFlavors {
        // What `assembleDebug` / `assembleRelease` and the IDE pick by default, and the build
        // the GitHub release APK comes from. No Firebase, no Google Play Services.
        create("opensource") {
            dimension = "distribution"
            isDefault = true
        }
        // The Play Store build: same app plus Firebase Analytics and Crashlytics.
        create("play") {
            dimension = "distribution"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    packaging {
        jniLibs {
            keepDebugSymbols.add("**/*.so")
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}
