# Keep JavaScriptInterface methods used by the secfactor-chat WebView
-keepclassmembers class com.secfactor.chat.MainActivity$AndroidBridge {
    @android.webkit.JavascriptInterface <methods>;
}
