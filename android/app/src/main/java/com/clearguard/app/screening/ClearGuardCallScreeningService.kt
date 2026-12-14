package com.clearguard.app.screening

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection
import androidx.core.app.NotificationCompat
import com.clearguard.app.MainActivity
import com.clearguard.app.network.ClearGuardApiClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Implements Android's documented CallScreeningService API (requires user-granted ROLE_CALL_SCREENING).
 * Accesses ONLY caller handle/number, call direction, and (on API 30+) carrier STIR/SHAKEN verification status.
 * Never accesses call audio, never records calls, and never uploads contacts.
 */
class ClearGuardCallScreeningService : CallScreeningService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val rawNumber = callDetails.handle?.schemeSpecificPart?.trim().orEmpty()
        val rawDigits = rawNumber.filter { it.isDigit() }
        val stirShakenStatus = readStirShakenStatus(callDetails)
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val userBlockedNumbers = prefs.getStringSet(KEY_BLOCKED_NUMBERS, emptySet()) ?: emptySet()
        val isUserBlocked = rawDigits.length >= 6 && userBlockedNumbers.any { saved ->
            val savedDigits = saved.filter { it.isDigit() }
            savedDigits.isNotEmpty() && (
                savedDigits == rawDigits ||
                    (rawDigits.length >= 10 && savedDigits.endsWith(rawDigits.takeLast(10))) ||
                    (savedDigits.length >= 10 && rawDigits.endsWith(savedDigits.takeLast(10)))
                )
        }
        val silenceBlocked = prefs.getBoolean(KEY_SILENCE_BLOCKED, true)
        val autoDeclineBlocked = prefs.getBoolean(KEY_AUTO_DECLINE_BLOCKED, false)
        val useRemoteReputation = prefs.getBoolean(KEY_REMOTE_REPUTATION, false)
        val region = prefs.getString(KEY_REGION, "GLOBAL") ?: "GLOBAL"
        val userLine = prefs.getString(KEY_USER_PHONE, DEFAULT_USER_PHONE).orEmpty()
        val linePrefix = if (userLine.isNotBlank()) " (to $userLine)" else ""

        // Immediate local decision if user explicitly blocked this number
        if (isUserBlocked) {
            val response = CallResponse.Builder().apply {
                if (autoDeclineBlocked) {
                    setDisallowCall(true)
                    setRejectCall(true)
                } else if (silenceBlocked) {
                    setSilenceCall(true)
                }
            }.build()

            respondToCall(callDetails, response)
            postCallWarningNotification(
                number = rawNumber,
                title = "Possible scam: Number in your Blocked Callers list",
                body = if (autoDeclineBlocked) {
                    "Declined call from $rawNumber$linePrefix based on your Blocked Callers rule. Tap to review or report."
                } else {
                    "Incoming call from blocked number $rawNumber$linePrefix. Never share OTPs, PINs, or install remote-access apps."
                }
            )
            return
        }

        // If user did not enable remote backend reputation lookup, rely only on OS STIR/SHAKEN metadata
        if (!useRemoteReputation || rawNumber.isEmpty()) {
            respondToCall(callDetails, CallResponse.Builder().build())
            if (stirShakenStatus == "failed" && rawNumber.isNotEmpty()) {
                postCallWarningNotification(
                    number = rawNumber,
                    title = "Possible scam: Caller ID verification failed",
                    body = "Carrier STIR/SHAKEN check failed for $rawNumber (may be spoofed). Tap Decline/End call if unexpected."
                )
            }
            return
        }

        // Asynchronous call-screening lookup with strict timeout (< 2s) before responding to Telecom
        serviceScope.launch {
            val savedServerUrl = prefs.getString(KEY_API_BASE_URL, "").orEmpty()
            val apiClient = ClearGuardApiClient { savedServerUrl }
            val screenRes = apiClient.screenIncomingCall(
                phoneNumber = rawNumber,
                stirShakenStatus = stirShakenStatus,
                region = region,
                allowRemoteLookup = true,
                userAutoDeclineBlocked = autoDeclineBlocked,
                userSilenceBlocked = silenceBlocked
            )

            val result = screenRes.getOrNull()
            // Never automatically decline or hang up unless OS allows AND user explicitly enabled it for blocked numbers
            val response = CallResponse.Builder().build()
            respondToCall(callDetails, response)

            if (result != null && result.warningLabel == "Possible scam") {
                val topReason = result.evidenceTitles.firstOrNull() ?: result.summary
                postCallWarningNotification(
                    number = rawNumber,
                    title = "Possible scam: $rawNumber",
                    body = "$topReason Tap Decline/End call if you did not expect this call."
                )
            }
        }
    }

    private fun readStirShakenStatus(callDetails: Call.Details): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return "unavailable"
        }
        return when (callDetails.callerNumberVerificationStatus) {
            Connection.VERIFICATION_STATUS_PASSED -> "passed"
            Connection.VERIFICATION_STATUS_FAILED -> "failed"
            Connection.VERIFICATION_STATUS_NOT_VERIFIED -> "not_verified"
            else -> "unavailable"
        }
    }

    private fun postCallWarningNotification(number: String, title: String, body: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Call Screening Alerts",
                NotificationManager.IMPORTANCE_HIGH
            )
            manager.createNotificationChannel(channel)
        }

        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_CALLER_NUMBER, number)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            number.hashCode(),
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()

        manager.notify(1001, notification)
    }

    companion object {
        const val PREFS_NAME = "clearguard_call_screening"
        const val KEY_BLOCKED_NUMBERS = "user_blocked_numbers"
        const val KEY_SILENCE_BLOCKED = "silence_user_blocked"
        const val KEY_AUTO_DECLINE_BLOCKED = "auto_decline_user_blocked"
        const val KEY_REMOTE_REPUTATION = "use_remote_reputation"
        const val KEY_REGION = "guidance_region"
        const val KEY_USER_PHONE = "user_phone_number"
        const val KEY_API_BASE_URL = "api_base_url"
        const val DEFAULT_USER_PHONE = ""
        const val EXTRA_CALLER_NUMBER = "extra_caller_number"
        private const val CHANNEL_ID = "clearguard_call_alerts"
    }
}
