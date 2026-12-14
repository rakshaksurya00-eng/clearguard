package com.clearguard.app

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import androidx.core.content.ContextCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.clearguard.app.network.CheckSummary
import com.clearguard.app.network.ClearGuardApiClient
import com.clearguard.app.privacy.OtpMasker
import com.clearguard.app.privacy.ScamKeywordExtractor
import com.clearguard.app.screening.ClearGuardCallScreeningService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val BurgundyPeachColorScheme = lightColorScheme(
    primary = Color(0xFF6E142C),
    onPrimary = Color(0xFFFFFBF8),
    primaryContainer = Color(0xFFF9E1D6),
    onPrimaryContainer = Color(0xFF2B0D14),
    secondary = Color(0xFF8C2D42),
    onSecondary = Color(0xFFFFFBF8),
    secondaryContainer = Color(0xFFF7E5D8),
    onSecondaryContainer = Color(0xFF2B0D14),
    background = Color(0xFFFDF3EC),
    onBackground = Color(0xFF2B0D14),
    surface = Color(0xFFFFFBF8),
    onSurface = Color(0xFF2B0D14),
    surfaceVariant = Color(0xFFF7E5D8),
    onSurfaceVariant = Color(0xFF5C2D38),
    outline = Color(0xFFC79A8B)
)

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val extraCaller = intent?.getStringExtra(ClearGuardCallScreeningService.EXTRA_CALLER_NUMBER).orEmpty()
        val initialSharedText = extractSharedContent(intent)
        val initialChannel = when {
            extraCaller.isNotBlank() -> "call"
            intent?.action == Intent.ACTION_VIEW -> "url"
            else -> "sms"
        }

        setContent {
            MaterialTheme(colorScheme = BurgundyPeachColorScheme) {
                ClearGuardAndroidScreen(
                    initialChannel = initialChannel,
                    initialContent = initialSharedText,
                    initialCallerNumber = extraCaller
                )
            }
        }
    }

    private fun extractSharedContent(intent: Intent?): String {
        if (intent == null) return ""
        return when (intent.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
            Intent.ACTION_VIEW -> intent.dataString.orEmpty()
            else -> ""
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ClearGuardAndroidScreen(
    initialChannel: String,
    initialContent: String,
    initialCallerNumber: String = ""
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember {
        context.getSharedPreferences(ClearGuardCallScreeningService.PREFS_NAME, Context.MODE_PRIVATE)
    }
    var apiBaseUrl by remember {
        mutableStateOf(prefs.getString(ClearGuardCallScreeningService.KEY_API_BASE_URL, "") ?: "")
    }
    val apiClient = remember {
        ClearGuardApiClient {
            prefs.getString(ClearGuardCallScreeningService.KEY_API_BASE_URL, "").orEmpty()
        }
    }

    var channel by remember { mutableStateOf(initialChannel) }
    var content by remember { mutableStateOf(initialContent) }
    var phoneNumber by remember { mutableStateOf(initialCallerNumber) }
    var userPhoneNumber by remember {
        mutableStateOf(
            prefs.getString(
                ClearGuardCallScreeningService.KEY_USER_PHONE,
                ClearGuardCallScreeningService.DEFAULT_USER_PHONE
            ) ?: ClearGuardCallScreeningService.DEFAULT_USER_PHONE
        )
    }
    var region by remember { mutableStateOf(prefs.getString(ClearGuardCallScreeningService.KEY_REGION, "GLOBAL") ?: "GLOBAL") }
    var allowRemoteLookup by remember {
        mutableStateOf(prefs.getBoolean(ClearGuardCallScreeningService.KEY_REMOTE_REPUTATION, false))
    }
    var silenceBlocked by remember {
        mutableStateOf(prefs.getBoolean(ClearGuardCallScreeningService.KEY_SILENCE_BLOCKED, true))
    }
    var autoDeclineBlocked by remember {
        mutableStateOf(prefs.getBoolean(ClearGuardCallScreeningService.KEY_AUTO_DECLINE_BLOCKED, false))
    }
    var moneyTransferred by remember { mutableStateOf(false) }
    var isSimulatedDemo by remember { mutableStateOf(false) }
    var showReportConfirm by remember { mutableStateOf(false) }
    var reportConfirmedCheck by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<CheckSummary?>(null) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var blockedNumbers by remember {
        mutableStateOf(prefs.getStringSet(ClearGuardCallScreeningService.KEY_BLOCKED_NUMBERS, emptySet())?.toList().orEmpty())
    }

    val roleManager = remember {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            context.getSystemService(Context.ROLE_SERVICE) as? RoleManager
        } else null
    }
    val callScreeningAvailable = remember {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            roleManager != null &&
            roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)
    }
    var callScreeningHeld by remember {
        mutableStateOf(
            if (callScreeningAvailable && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                roleManager!!.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
            } else false
        )
    }

    val callScreeningUiState = when {
        !callScreeningAvailable -> "Unavailable on this device"
        callScreeningHeld -> "Screening enabled"
        else -> "Needs setup"
    }

    val roleLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        if (callScreeningAvailable && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            callScreeningHeld = roleManager!!.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { }

    val speechAvailable = remember { SpeechRecognizer.isRecognitionAvailable(context) }
    val onDeviceSpeechAvailable = remember {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            SpeechRecognizer.isOnDeviceRecognitionAvailable(context)
    }
    var micListening by remember { mutableStateOf(false) }
    var micShouldContinue by remember { mutableStateOf(false) }
    var micMatchedTerms by remember { mutableStateOf<List<String>>(emptyList()) }
    var micMatchedCategories by remember { mutableStateOf<List<String>>(emptyList()) }
    var micStatusNote by remember { mutableStateOf<String?>(null) }
    var activeRecognizer by remember { mutableStateOf<SpeechRecognizer?>(null) }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var micRetryCount by remember { mutableStateOf(0) }

    fun inspectTransientSpeech(texts: List<String>) {
        val joined = texts.joinToString(" ")
        if (joined.isBlank()) return
        val extracted = ScamKeywordExtractor.extract(joined)
        if (extracted.matchedTerms.isNotEmpty()) {
            micMatchedTerms = (micMatchedTerms + extracted.matchedTerms).distinct()
            micMatchedCategories = (micMatchedCategories + extracted.matchedCategories).distinct()
        }
    }

    val fallbackSpeechLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { activityResult ->
        val texts = activityResult.data?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS).orEmpty()
        inspectTransientSpeech(texts)
        micListening = false
        micShouldContinue = false
        micStatusNote = if (micMatchedTerms.isNotEmpty()) {
            "Matched scam keywords kept; all other speech discarded."
        } else {
            "Voice check finished. No scam keywords found; speech discarded."
        }
    }

    fun stopBuiltInSpeechCheck() {
        micShouldContinue = false
        mainHandler.removeCallbacksAndMessages(null)
        try {
            activeRecognizer?.cancel()
            activeRecognizer?.destroy()
        } catch (_: Exception) {
        }
        activeRecognizer = null
        micListening = false
        micStatusNote = if (micMatchedTerms.isNotEmpty()) {
            "Stopped listening. Only matched scam keywords were kept."
        } else {
            "Stopped listening. No scam keywords found; non-scam speech discarded."
        }
    }

    fun startBuiltInSpeechCheck(resetPrevious: Boolean = true, preferOnDevice: Boolean = false) {
        if (!speechAvailable && !onDeviceSpeechAvailable) {
            micListening = false
            micShouldContinue = false
            micStatusNote = "No background SpeechRecognizer found; opening built-in voice prompt instead."
            try {
                val promptIntent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
                    putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                    putExtra(RecognizerIntent.EXTRA_PROMPT, "ClearGuard keyword check (only scam terms kept)")
                    putExtra(RecognizerIntent.EXTRA_LANGUAGE, if (region == "IN") "en-IN" else "en-US")
                }
                fallbackSpeechLauncher.launch(promptIntent)
            } catch (_: Exception) {
                micStatusNote = "Built-in Android speech recognition is unavailable on this device."
            }
            return
        }

        mainHandler.removeCallbacksAndMessages(null)
        try {
            activeRecognizer?.cancel()
            activeRecognizer?.destroy()
        } catch (_: Exception) {
        }
        activeRecognizer = null

        val useOnDevice = (preferOnDevice || !speechAvailable) &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            onDeviceSpeechAvailable
        val recognizer = try {
            if (useOnDevice && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                SpeechRecognizer.createOnDeviceSpeechRecognizer(context)
            } else {
                SpeechRecognizer.createSpeechRecognizer(context)
            }
        } catch (_: Exception) {
            SpeechRecognizer.createSpeechRecognizer(context)
        }

        val recIntent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(RecognizerIntent.EXTRA_CALLING_PACKAGE, context.packageName)
            putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
            putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
            putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 3)
            putExtra(RecognizerIntent.EXTRA_LANGUAGE, if (region == "IN") "en-IN" else "en-US")
            if (useOnDevice) {
                putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true)
            }
        }

        if (resetPrevious) {
            micMatchedTerms = emptyList()
            micMatchedCategories = emptyList()
            micRetryCount = 0
        }

        recognizer.setRecognitionListener(object : RecognitionListener {
            override fun onReadyForSpeech(params: Bundle?) {
                micRetryCount = 0
                micStatusNote = "Listening via built-in mic (zero audio saved; non-scam words discarded)."
            }
            override fun onBeginningOfSpeech() {}
            override fun onRmsChanged(rmsdB: Float) {}
            override fun onBufferReceived(buffer: ByteArray?) {}
            override fun onEndOfSpeech() {}
            override fun onError(error: Int) {
                if (!micShouldContinue) return
                val isPauseOrBusy = error == SpeechRecognizer.ERROR_NO_MATCH ||
                    error == SpeechRecognizer.ERROR_SPEECH_TIMEOUT ||
                    error == SpeechRecognizer.ERROR_RECOGNIZER_BUSY
                if (isPauseOrBusy) {
                    micStatusNote = "Listening via built-in mic (waiting for caller speech; zero audio saved)..."
                    mainHandler.postDelayed({
                        if (micShouldContinue) {
                            startBuiltInSpeechCheck(resetPrevious = false, preferOnDevice = useOnDevice)
                        }
                    }, if (error == SpeechRecognizer.ERROR_RECOGNIZER_BUSY) 450L else 250L)
                    return
                }
                if ((error == SpeechRecognizer.ERROR_CLIENT || error == SpeechRecognizer.ERROR_NETWORK || error == SpeechRecognizer.ERROR_SERVER) &&
                    !useOnDevice && onDeviceSpeechAvailable && micRetryCount < 1
                ) {
                    micRetryCount += 1
                    micStatusNote = "Switching to on-device speech check..."
                    mainHandler.postDelayed({
                        if (micShouldContinue) {
                            startBuiltInSpeechCheck(resetPrevious = false, preferOnDevice = true)
                        }
                    }, 300L)
                    return
                }
                micShouldContinue = false
                micListening = false
                micStatusNote = when (error) {
                    SpeechRecognizer.ERROR_AUDIO -> "Microphone audio unavailable (another call or app may hold exclusive mic focus). Put caller on speaker or use Call Context above."
                    SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> "Microphone permission is required for speakerphone keyword listening."
                    SpeechRecognizer.ERROR_NETWORK, SpeechRecognizer.ERROR_NETWORK_TIMEOUT -> "Speech recognition needs network or offline English voice pack downloaded in Android settings."
                    else -> "Built-in speech recognizer could not stay open (code $error). Try tapping Start again."
                }
            }
            override fun onResults(results: Bundle?) {
                val texts = results?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty()
                inspectTransientSpeech(texts)
                if (micShouldContinue) {
                    mainHandler.postDelayed({
                        if (micShouldContinue) {
                            startBuiltInSpeechCheck(resetPrevious = false, preferOnDevice = useOnDevice)
                        }
                    }, 220L)
                } else {
                    micListening = false
                }
            }
            override fun onPartialResults(partialResults: Bundle?) {
                val texts = partialResults?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty()
                inspectTransientSpeech(texts)
            }
            override fun onEvent(eventType: Int, params: Bundle?) {}
        })

        activeRecognizer = recognizer
        micShouldContinue = true
        micListening = true
        micStatusNote = "Starting built-in SpeechRecognizer..."
        try {
            recognizer.startListening(recIntent)
        } catch (_: Exception) {
            micShouldContinue = false
            micListening = false
            micStatusNote = "Unable to start built-in SpeechRecognizer on this device."
        }
    }

    val audioPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            startBuiltInSpeechCheck(resetPrevious = true)
        } else {
            micShouldContinue = false
            micListening = false
            micStatusNote = "Microphone permission was declined. Keyword-only speech check remains off."
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            micShouldContinue = false
            mainHandler.removeCallbacksAndMessages(null)
            try {
                activeRecognizer?.cancel()
                activeRecognizer?.destroy()
            } catch (_: Exception) {
            }
            activeRecognizer = null
        }
    }

    val maskedPreview = remember(content) { OtpMasker.mask(content) }

    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("ClearGuard Android", style = MaterialTheme.typography.headlineSmall)
            Text(
                "Check suspicious calls, SMS, links, emails, and social posts. Works without any account or sign-in.",
                style = MaterialTheme.typography.bodyMedium
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("call", "sms", "url", "email", "social").forEach { ch ->
                    OutlinedButton(onClick = {
                        channel = ch
                        isSimulatedDemo = false
                        result = null
                    }) {
                        Text(ch.uppercase())
                    }
                }
            }

            if (channel == "call") {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("Live Call Screening Status: $callScreeningUiState", style = MaterialTheme.typography.titleMedium)
                        Text("Protected device line: $userPhoneNumber")
                        OutlinedTextField(
                            value = userPhoneNumber,
                            onValueChange = { next ->
                                userPhoneNumber = next
                                prefs.edit().putString(ClearGuardCallScreeningService.KEY_USER_PHONE, next.trim()).apply()
                            },
                            label = { Text("Your phone number (line label)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = apiBaseUrl,
                            onValueChange = { next ->
                                apiBaseUrl = next
                                prefs.edit().putString(ClearGuardCallScreeningService.KEY_API_BASE_URL, next.trim()).apply()
                            },
                            label = { Text("ClearGuard Server URL (https://... or local LAN http://...)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            when (callScreeningUiState) {
                                "Screening enabled" ->
                                    "Android CallScreeningService is active. Inspects incoming caller number, direction, and STIR/SHAKEN verification status only—never call audio or contacts."
                                "Needs setup" ->
                                    "Requires enabling ClearGuard as your Android Caller ID & spam app. Only caller number and carrier verification status are checked; call audio is never recorded or accessed."
                                else ->
                                    "CallScreeningService requires Android 10+ with the telecom Call Screening role. Use Check this number and the in-call safety guide below."
                            }
                        )
                        if (callScreeningUiState == "Needs setup" && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            OutlinedButton(onClick = {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                    ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                                ) {
                                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                                val roleIntent = roleManager!!.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING)
                                roleLauncher.launch(roleIntent)
                            }) {
                                Text("Enable Call Screening Role")
                            }
                        }

                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = allowRemoteLookup,
                                onCheckedChange = { checked ->
                                    allowRemoteLookup = checked
                                    prefs.edit().putBoolean(ClearGuardCallScreeningService.KEY_REMOTE_REPUTATION, checked).apply()
                                }
                            )
                            Text("Check incoming numbers against ClearGuard reputation & user reports")
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = silenceBlocked,
                                onCheckedChange = { checked ->
                                    silenceBlocked = checked
                                    prefs.edit().putBoolean(ClearGuardCallScreeningService.KEY_SILENCE_BLOCKED, checked).apply()
                                }
                            )
                            Text("Silence calls from my Blocked Callers list")
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = autoDeclineBlocked,
                                onCheckedChange = { checked ->
                                    autoDeclineBlocked = checked
                                    prefs.edit().putBoolean(ClearGuardCallScreeningService.KEY_AUTO_DECLINE_BLOCKED, checked).apply()
                                }
                            )
                            Text("Auto-decline ONLY numbers in my Blocked Callers list")
                        }

                        OutlinedButton(onClick = {
                            isSimulatedDemo = true
                            phoneNumber = "+91 98000 00123"
                            content = "Caller claimed CBI digital arrest for illegal parcel and asked to install AnyDesk."
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    apiClient.screenIncomingCall(
                                        phoneNumber = phoneNumber,
                                        stirShakenStatus = "failed",
                                        region = region,
                                        allowRemoteLookup = false,
                                        userAutoDeclineBlocked = autoDeclineBlocked,
                                        userSilenceBlocked = silenceBlocked,
                                        callContext = content,
                                        moneyTransferred = moneyTransferred,
                                        isSimulatedDemo = true
                                    )
                                }
                                res.onSuccess { result = it }.onFailure { statusMessage = it.message }
                            }
                        }) {
                            Text("Run Simulated Demo Call (Not Live Screening)")
                        }
                    }
                }

                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val micStatusLabel = when {
                            micListening -> "Listening (No audio saved)"
                            !speechAvailable && !onDeviceSpeechAvailable -> "System voice fallback"
                            else -> "Ready (Consent required)"
                        }
                        Text("Built-in Speakerphone Keyword Check: $micStatusLabel", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Uses Android's built-in SpeechRecognizer on your microphone only while you keep this active on speakerphone. Never saves audio files, never intercepts hidden GSM audio, and keeps ONLY matched scam-trigger keywords."
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!micListening) {
                                Button(
                                    onClick = {
                                        if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                                            startBuiltInSpeechCheck(resetPrevious = true)
                                        } else {
                                            audioPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                        }
                                    }
                                ) {
                                    Text("Start Keyword-Only Check")
                                }
                            } else {
                                OutlinedButton(onClick = { stopBuiltInSpeechCheck() }) {
                                    Text("Stop Listening")
                                }
                            }
                            if (micMatchedTerms.isNotEmpty()) {
                                OutlinedButton(onClick = {
                                    val kwText = "Matched scam keywords: ${micMatchedTerms.joinToString(", ")}"
                                    content = kwText
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            apiClient.screenIncomingCall(
                                                phoneNumber = phoneNumber.ifBlank { "Unknown number" },
                                                stirShakenStatus = "unavailable",
                                                region = region,
                                                allowRemoteLookup = allowRemoteLookup,
                                                userAutoDeclineBlocked = autoDeclineBlocked,
                                                userSilenceBlocked = silenceBlocked,
                                                callContext = kwText,
                                                moneyTransferred = moneyTransferred,
                                                isSimulatedDemo = false
                                            )
                                        }
                                        res.onSuccess { result = it }.onFailure { statusMessage = it.message }
                                    }
                                }) {
                                    Text("Assess Keywords")
                                }
                            }
                        }
                        micStatusNote?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                        if (micMatchedTerms.isNotEmpty()) {
                            Text(
                                "Possible scam keywords heard: ${micMatchedTerms.joinToString(", ")} (${micMatchedCategories.joinToString(", ")})",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = phoneNumber,
                    onValueChange = { phoneNumber = it },
                    label = { Text("Caller phone number") },
                    modifier = Modifier.fillMaxWidth()
                )
            }

            OutlinedTextField(
                value = content,
                onValueChange = { content = it },
                label = { Text(if (channel == "call") "What did the caller say or demand?" else "Message, URL, or email ($channel)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 3
            )

            if (maskedPreview.hasOtp) {
                Text(
                    "OTP masked locally: ${maskedPreview.maskedText}",
                    style = MaterialTheme.typography.bodySmall
                )
            }

            if (channel == "call") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = moneyTransferred,
                        onCheckedChange = { moneyTransferred = it }
                    )
                    Text("Money was already transferred or OTP shared")
                }
            } else {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = allowRemoteLookup,
                        onCheckedChange = { allowRemoteLookup = it }
                    )
                    Text("Allow live URL DNS / RDAP / Web Risk lookup")
                }
            }

            Button(
                onClick = {
                    isSimulatedDemo = false
                    scope.launch {
                        statusMessage = "Checking..."
                        val res = withContext(Dispatchers.IO) {
                            if (channel == "call") {
                                apiClient.screenIncomingCall(
                                    phoneNumber = phoneNumber,
                                    stirShakenStatus = "unavailable",
                                    region = region,
                                    allowRemoteLookup = allowRemoteLookup,
                                    userAutoDeclineBlocked = autoDeclineBlocked,
                                    userSilenceBlocked = silenceBlocked,
                                    callContext = content,
                                    moneyTransferred = moneyTransferred,
                                    isSimulatedDemo = false
                                )
                            } else {
                                apiClient.checkContent(
                                    channel = channel,
                                    content = content,
                                    region = region,
                                    allowRemoteLookup = allowRemoteLookup
                                )
                            }
                        }
                        res.onSuccess {
                            result = it
                            statusMessage = null
                        }.onFailure {
                            statusMessage = it.message ?: "Check failed"
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (channel == "call") "Check this number" else "Check for warning signs")
            }

            if (channel == "call" && phoneNumber.isNotBlank()) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val updated = (blockedNumbers + phoneNumber.trim()).distinct()
                            prefs.edit()
                                .putStringSet(ClearGuardCallScreeningService.KEY_BLOCKED_NUMBERS, updated.toSet())
                                .apply()
                            blockedNumbers = updated
                            statusMessage = "Blocked ${phoneNumber.trim()} locally."
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Block number")
                    }
                    OutlinedButton(
                        onClick = { showReportConfirm = !showReportConfirm },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Report this number")
                    }
                }
            }

            if (showReportConfirm && phoneNumber.isNotBlank()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("Review before reporting", style = MaterialTheme.typography.titleMedium)
                        Text("Only this number (${phoneNumber.trim()}) and your summary notes will be saved. ClearGuard never auto-files police reports or uploads contacts.")
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = reportConfirmedCheck,
                                onCheckedChange = { reportConfirmedCheck = it }
                            )
                            Text("I confirm I reviewed this evidence and want to save this report.")
                        }
                        Button(
                            enabled = reportConfirmedCheck,
                            onClick = {
                                scope.launch {
                                    val rep = withContext(Dispatchers.IO) {
                                        apiClient.submitConfirmedPhoneReport(
                                            phoneNumber = phoneNumber.trim(),
                                            category = "impersonation",
                                            notes = content.take(200),
                                            region = region
                                        )
                                    }
                                    rep.onSuccess {
                                        showReportConfirm = false
                                        reportConfirmedCheck = false
                                        statusMessage = "Confirmed number report saved."
                                    }.onFailure {
                                        statusMessage = it.message ?: "Unable to save report"
                                    }
                                }
                            }
                        ) {
                            Text("Confirm & Submit Report")
                        }
                    }
                }
            }

            result?.let { summary ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (isSimulatedDemo) {
                            Text("SIMULATED DEMO CALL — NOT LIVE CALL SCREENING", style = MaterialTheme.typography.labelMedium)
                        }
                        if (summary.warningLabel.isNotBlank()) {
                            Text("${summary.warningLabel} (${summary.riskLevel.uppercase()})", style = MaterialTheme.typography.titleMedium)
                        }
                        Text(summary.headline)
                        Text(summary.summary)
                        summary.evidenceTitles.forEach { title ->
                            Text("• $title")
                        }
                        summary.actions.forEach { act ->
                            Text("Next step: $act")
                        }
                        if (summary.shouldBlockUrl) {
                            Text("Blocked: confirmed malicious or unsafe link.")
                        }
                    }
                }
            }

            statusMessage?.let { Text(it) }
        }
    }
}
