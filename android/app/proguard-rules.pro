# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# BouncyCastle PQ interop spike (bcprov/bctls 1.81, pinned in build.gradle):
# provider classes are loaded reflectively by JCA/JSSE names ("ML-KEM-768",
# "ML-DSA-65", "BCJSSE"), so R8 must not strip or rename them.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# Conscrypt Android 2.10.0 (pinned in build.gradle): JCA/JSSE provider and JNI
# entry points must not be stripped or renamed in release builds.
-keep class org.conscrypt.** { *; }
-dontwarn org.conscrypt.**
