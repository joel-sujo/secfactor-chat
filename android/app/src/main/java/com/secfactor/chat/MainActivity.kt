package com.secfactor.chat

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import androidx.lifecycle.lifecycleScope
import androidx.webkit.WebViewAssetLoader
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.android.libraries.identity.googleid.GoogleIdTokenParsingException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class MainActivity : AppCompatActivity() {

    private var webView: WebView? = null
    private lateinit var assetLoader: WebViewAssetLoader

    private var filePathCallback: ValueCallback<Array<Uri>>? = null
    private var pendingSaveReqId: String? = null
    private var pendingSaveContent: String? = null

    private var isAwaitingExternalActivity = false
    private var backgroundedAtElapsedMs: Long = 0L
    private val appPinPrefs by lazy {
        getSharedPreferences("secfactor_app_pin", Context.MODE_PRIVATE)
    }

    companion object {
        private const val VIRTUAL_HOST = "localhost"
        private const val ENTRY_URL = "https://$VIRTUAL_HOST/index.html"
        private const val BACKGROUND_LOCK_GRACE_MS = 15_000L
    }

    private val openFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        isAwaitingExternalActivity = false
        val callback = filePathCallback
        filePathCallback = null
        if (callback != null) {
            if (uri != null) {
                callback.onReceiveValue(arrayOf(uri))
            } else {
                callback.onReceiveValue(null)
            }
        }
    }

    private val saveFileLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        isAwaitingExternalActivity = false
        val reqId = pendingSaveReqId
        val content = pendingSaveContent
        pendingSaveReqId = null
        pendingSaveContent = null

        if (reqId.isNullOrEmpty()) return@registerForActivityResult
        if (uri == null || content == null) {
            notifyFileSaveResult(reqId, false, "File save was cancelled.")
            return@registerForActivityResult
        }

        lifecycleScope.launch {
            val writeError = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(StandardCharsets.UTF_8))
                        out.flush()
                    } ?: return@withContext "Could not open selected destination."
                    null
                } catch (e: Exception) {
                    e.localizedMessage ?: "Failed to write file."
                }
            }
            if (writeError == null) {
                notifyFileSaveResult(reqId, true, "")
            } else {
                notifyFileSaveResult(reqId, false, writeError)
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val rootContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0A0F0E"))
        }

        val createdWebView = try {
            WebView(this).apply {
                setBackgroundColor(Color.parseColor("#0A0F0E"))
            }
        } catch (t: Throwable) {
            null
        }

        if (createdWebView == null) {
            val fallbackText = TextView(this).apply {
                text = "Android System WebView is unavailable or updating. Please update Android System WebView from Google Play and reopen secfactor-chat."
                setTextColor(Color.parseColor("#ECF2F0"))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                gravity = Gravity.CENTER
                val pad = (24 * resources.displayMetrics.density).toInt()
                setPadding(pad, pad, pad, pad)
            }
            rootContainer.addView(
                fallbackText,
                FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT
                )
            )
            setContentView(rootContainer)
            return
        }

        webView = createdWebView
        rootContainer.addView(
            createdWebView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        setContentView(rootContainer)

        runCatching {
            WindowCompat.setDecorFitsSystemWindows(window, false)
        }
        rootContainer.post {
            runCatching {
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = false
                    isAppearanceLightNavigationBars = false
                }
            }
            ViewCompat.requestApplyInsets(rootContainer)
        }

        assetLoader = WebViewAssetLoader.Builder()
            .setDomain(VIRTUAL_HOST)
            .addPathHandler("/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        createdWebView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            allowFileAccess = false
            allowContentAccess = true
            mediaPlaybackRequiresUserGesture = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportZoom(false)
            builtInZoomControls = false
            displayZoomControls = false
        }

        createdWebView.addJavascriptInterface(AndroidBridge(), "AndroidBridge")

        createdWebView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView?,
                request: WebResourceRequest?
            ): WebResourceResponse? {
                val url = request?.url ?: return null
                return assetLoader.shouldInterceptRequest(url)
            }

            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                val url = request?.url ?: return false
                if (url.scheme == "https" && url.host == VIRTUAL_HOST) {
                    return false
                }
                return try {
                    startActivity(Intent(Intent.ACTION_VIEW, url))
                    true
                } catch (_: Exception) {
                    true
                }
            }
        }

        createdWebView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?
            ): Boolean {
                this@MainActivity.filePathCallback?.onReceiveValue(null)
                if (filePathCallback == null) return false
                this@MainActivity.filePathCallback = filePathCallback
                isAwaitingExternalActivity = true
                return try {
                    val rawMimeTypes = fileChooserParams?.acceptTypes
                        ?.map { it.trim() }
                        ?.filter { it.isNotBlank() && it.contains("/") }
                        .orEmpty()
                    val mimeTypes = if (rawMimeTypes.isEmpty()) {
                        arrayOf("text/plain", "*/*")
                    } else {
                        (rawMimeTypes + "*/*").distinct().toTypedArray()
                    }
                    openFileLauncher.launch(mimeTypes)
                    true
                } catch (_: Exception) {
                    isAwaitingExternalActivity = false
                    this@MainActivity.filePathCallback = null
                    filePathCallback.onReceiveValue(null)
                    false
                }
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val wv = webView
                if (wv == null) {
                    moveTaskToBack(true)
                    return
                }
                wv.evaluateJavascript(
                    "(function(){ return typeof window.__handleAndroidBack === 'function' ? !!window.__handleAndroidBack() : false; })()"
                ) { result ->
                    if (result != "true") {
                        moveTaskToBack(true)
                    }
                }
            }
        })

        if (savedInstanceState != null) {
            createdWebView.restoreState(savedInstanceState)
        } else {
            createdWebView.loadUrl(ENTRY_URL)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        webView?.saveState(outState)
    }

    override fun onStart() {
        super.onStart()
        val leftAt = backgroundedAtElapsedMs
        backgroundedAtElapsedMs = 0L
        if (leftAt > 0L) {
            val elapsedMs = (SystemClock.elapsedRealtime() - leftAt).coerceAtLeast(0L)
            val reason = JSONObject.quote(
                "App became inactive — unlock to continue."
            )
            webView?.evaluateJavascript(
                "if (typeof window.__onAndroidForeground === 'function') { window.__onAndroidForeground($elapsedMs, $reason); } else if ($elapsedMs >= $BACKGROUND_LOCK_GRACE_MS && typeof window.__lockForAndroidLifecycle === 'function') { window.__lockForAndroidLifecycle($reason); }",
                null
            )
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !isAwaitingExternalActivity) {
            backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
        } else {
            backgroundedAtElapsedMs = 0L
        }
    }

    override fun onDestroy() {
        filePathCallback?.onReceiveValue(null)
        filePathCallback = null
        webView?.let { wv ->
            (wv.parent as? ViewGroup)?.removeView(wv)
            wv.destroy()
        }
        webView = null
        super.onDestroy()
    }

    private fun notifyFileSaveResult(reqId: String, saved: Boolean, errorMessage: String) {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val qId = JSONObject.quote(reqId)
            val qErr = JSONObject.quote(errorMessage)
            webView?.evaluateJavascript(
                "if (typeof window.__onAndroidFileSaveResult === 'function') window.__onAndroidFileSaveResult($qId, $saved, $qErr);",
                null
            )
        }
    }

    private fun notifyGoogleSignInResult(reqId: String, idToken: String, errorMessage: String) {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val qId = JSONObject.quote(reqId)
            val qTok = JSONObject.quote(idToken)
            val qErr = JSONObject.quote(errorMessage)
            webView?.evaluateJavascript(
                "if (typeof window.__onAndroidGoogleSignInResult === 'function') window.__onAndroidGoogleSignInResult($qId, $qTok, $qErr);",
                null
            )
        }
    }

    private fun normalizePinUser(username: String): String {
        return username.trim().lowercase()
    }

    private fun hashPinWithSalt(salt: ByteArray, pin: String): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(salt)
        digest.update(pin.toByteArray(StandardCharsets.UTF_8))
        return digest.digest()
    }

    inner class AndroidBridge {

        @JavascriptInterface
        fun hasAppPin(username: String): Boolean {
            val key = normalizePinUser(username)
            if (key.isEmpty()) return false
            return appPinPrefs.contains("pin_$key")
        }

        @JavascriptInterface
        fun setAppPin(username: String, pin: String): Boolean {
            val key = normalizePinUser(username)
            if (key.isEmpty() || pin.length != 6 || !pin.all { it.isDigit() }) return false
            return try {
                val salt = ByteArray(16)
                SecureRandom().nextBytes(salt)
                val hash = hashPinWithSalt(salt, pin)
                val encoded = "${Base64.encodeToString(salt, Base64.NO_WRAP)}:${Base64.encodeToString(hash, Base64.NO_WRAP)}"
                appPinPrefs.edit().putString("pin_$key", encoded).commit()
            } catch (_: Exception) {
                false
            }
        }

        @JavascriptInterface
        fun verifyAppPin(username: String, pin: String): Boolean {
            val key = normalizePinUser(username)
            if (key.isEmpty() || pin.length != 6 || !pin.all { it.isDigit() }) return false
            val stored = appPinPrefs.getString("pin_$key", null) ?: return false
            val parts = stored.split(":")
            if (parts.size != 2) return false
            return try {
                val salt = Base64.decode(parts[0], Base64.NO_WRAP)
                val expectedHash = Base64.decode(parts[1], Base64.NO_WRAP)
                val actualHash = hashPinWithSalt(salt, pin)
                MessageDigest.isEqual(expectedHash, actualHash)
            } catch (_: Exception) {
                false
            }
        }

        @JavascriptInterface
        fun clearAppPin(username: String): Boolean {
            val key = normalizePinUser(username)
            if (key.isEmpty()) return false
            return try {
                appPinPrefs.edit().remove("pin_$key").commit()
            } catch (_: Exception) {
                false
            }
        }

        @JavascriptInterface
        fun copyText(text: String): Boolean {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                return try {
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        ?: return false
                    clipboard.setPrimaryClip(ClipData.newPlainText("secfactor-chat", text))
                    true
                } catch (_: Exception) {
                    false
                }
            }
            var copied = false
            val latch = CountDownLatch(1)
            runOnUiThread {
                copied = try {
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(ClipData.newPlainText("secfactor-chat", text))
                        true
                    } else {
                        false
                    }
                } catch (_: Exception) {
                    false
                }
                latch.countDown()
            }
            try {
                latch.await(1500L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            return copied
        }

        @JavascriptInterface
        fun clearLocalCaches() {
            runOnUiThread {
                runCatching {
                    webView?.clearCache(true)
                }
            }
        }

        @JavascriptInterface
        fun saveTextFile(reqId: String, filename: String, content: String) {
            runOnUiThread {
                val safeName = filename.ifBlank { "secfactor-chat-private-key.txt" }
                pendingSaveReqId = reqId
                pendingSaveContent = content
                isAwaitingExternalActivity = true
                try {
                    saveFileLauncher.launch(safeName)
                } catch (e: Exception) {
                    isAwaitingExternalActivity = false
                    pendingSaveReqId = null
                    pendingSaveContent = null
                    notifyFileSaveResult(
                        reqId,
                        false,
                        e.localizedMessage ?: "Could not open Android file saver."
                    )
                }
            }
        }

        @JavascriptInterface
        fun requestGoogleIdToken(reqId: String, clientId: String) {
            if (clientId.isBlank()) {
                notifyGoogleSignInResult(
                    reqId,
                    "",
                    "Missing Google OAuth client ID in firebase-applet-config.json."
                )
                return
            }

            lifecycleScope.launch {
                isAwaitingExternalActivity = true
                try {
                    val credentialManager = CredentialManager.create(this@MainActivity)
                    val googleIdOption = GetGoogleIdOption.Builder()
                        .setFilterByAuthorizedAccounts(false)
                        .setServerClientId(clientId)
                        .setAutoSelectEnabled(false)
                        .build()

                    val request = GetCredentialRequest.Builder()
                        .addCredentialOption(googleIdOption)
                        .build()

                    val result = credentialManager.getCredential(
                        context = this@MainActivity,
                        request = request
                    )
                    val credential = result.credential
                    if (credential is CustomCredential &&
                        credential.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
                    ) {
                        val googleCred = GoogleIdTokenCredential.createFrom(credential.data)
                        notifyGoogleSignInResult(reqId, googleCred.idToken, "")
                    } else {
                        notifyGoogleSignInResult(
                            reqId,
                            "",
                            "Unexpected credential type returned by Google."
                        )
                    }
                } catch (_: GetCredentialCancellationException) {
                    notifyGoogleSignInResult(reqId, "", "Google sign-in was cancelled.")
                } catch (_: NoCredentialException) {
                    notifyGoogleSignInResult(
                        reqId,
                        "",
                        "No Google account is available on this device, or this debug APK SHA-1 needs to be added in Firebase Console."
                    )
                } catch (e: GoogleIdTokenParsingException) {
                    notifyGoogleSignInResult(
                        reqId,
                        "",
                        e.localizedMessage ?: "Could not parse Google ID token."
                    )
                } catch (e: GetCredentialException) {
                    notifyGoogleSignInResult(
                        reqId,
                        "",
                        e.localizedMessage ?: "Google Sign-In failed on this Android device."
                    )
                } catch (e: Exception) {
                    notifyGoogleSignInResult(
                        reqId,
                        "",
                        e.localizedMessage ?: "Google Sign-In failed on this Android device."
                    )
                } finally {
                    isAwaitingExternalActivity = false
                }
            }
        }
    }
}
