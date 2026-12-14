package com.clearguard.app.network

import com.clearguard.app.BuildConfig
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class CheckSummary(
    val riskLevel: String,
    val warningLabel: String,
    val headline: String,
    val summary: String,
    val shouldBlockUrl: Boolean,
    val evidenceTitles: List<String>,
    val actions: List<String>
)

class ClearGuardApiClient(
    private val baseUrlProvider: () -> String = { BuildConfig.API_BASE_URL }
) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(1600, TimeUnit.MILLISECONDS)
        .readTimeout(2500, TimeUnit.MILLISECONDS)
        .build()

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    fun checkContent(
        channel: String,
        content: String,
        region: String,
        allowRemoteLookup: Boolean,
        phoneNumber: String? = null,
        callContext: String? = null,
        moneyTransferred: Boolean = false
    ): Result<CheckSummary> = runCatching {
        val payload = JSONObject().apply {
            put("channel", channel)
            put("content", content)
            put("region", region)
            put("allowRemoteLookup", allowRemoteLookup)
            put("moneyTransferred", moneyTransferred)
            if (!phoneNumber.isNullOrBlank()) put("phoneNumber", phoneNumber)
            if (!callContext.isNullOrBlank()) put("callContext", callContext)
        }

        val baseUrl = baseUrlProvider().trim().ifBlank { BuildConfig.API_BASE_URL }
        val request = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/api/check")
            .post(payload.toString().toRequestBody(jsonMediaType))
            .build()

        client.newCall(request).execute().use { response ->
            val raw = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                error("Server check failed (HTTP ${response.code})")
            }
            parseSummaryResponse(JSONObject(raw), defaultLabel = "")
        }
    }

    fun screenIncomingCall(
        phoneNumber: String,
        stirShakenStatus: String,
        region: String,
        allowRemoteLookup: Boolean,
        userAutoDeclineBlocked: Boolean,
        userSilenceBlocked: Boolean,
        callContext: String? = null,
        moneyTransferred: Boolean = false,
        isSimulatedDemo: Boolean = false
    ): Result<CheckSummary> = runCatching {
        val payload = JSONObject().apply {
            put("phoneNumber", phoneNumber)
            put("callDirection", "incoming")
            put("stirShakenStatus", stirShakenStatus)
            put("region", region)
            put("allowRemoteLookup", allowRemoteLookup)
            put("userAutoDeclineBlocked", userAutoDeclineBlocked)
            put("userSilenceBlocked", userSilenceBlocked)
            put("moneyTransferred", moneyTransferred)
            put("isSimulatedDemo", isSimulatedDemo)
            if (!callContext.isNullOrBlank()) put("callContext", callContext)
        }

        val baseUrl = baseUrlProvider().trim().ifBlank { BuildConfig.API_BASE_URL }
        val request = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/api/calls/screen")
            .post(payload.toString().toRequestBody(jsonMediaType))
            .build()

        client.newCall(request).execute().use { response ->
            val raw = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                error("Call screening lookup failed (HTTP ${response.code})")
            }
            val json = JSONObject(raw)
            parseSummaryResponse(json, defaultLabel = json.optString("warningLabel", ""))
        }
    }

    fun submitConfirmedPhoneReport(
        phoneNumber: String,
        category: String,
        notes: String,
        region: String
    ): Result<Unit> = runCatching {
        val payload = JSONObject().apply {
            put("channel", "call")
            put("indicatorType", "phone")
            put("maskedIndicator", phoneNumber)
            put("category", category)
            if (notes.isNotBlank()) put("userNotes", notes)
            put("userConfirmed", true)
            put("region", region)
        }
        val baseUrl = baseUrlProvider().trim().ifBlank { BuildConfig.API_BASE_URL }
        val request = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/api/reports")
            .post(payload.toString().toRequestBody(jsonMediaType))
            .build()

        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                error("Report submission failed (HTTP ${response.code})")
            }
        }
    }

    private fun parseSummaryResponse(json: JSONObject, defaultLabel: String): CheckSummary {
        val evidenceArr = json.optJSONArray("evidence")
        val titles = buildList {
            if (evidenceArr != null) {
                for (i in 0 until evidenceArr.length()) {
                    add(evidenceArr.getJSONObject(i).optString("title"))
                }
            }
        }
        val actionsArr = json.optJSONArray("actions")
        val actions = buildList {
            if (actionsArr != null) {
                for (i in 0 until actionsArr.length()) {
                    add(actionsArr.getJSONObject(i).optString("title"))
                }
            }
        }
        val urlArr = json.optJSONArray("urlFindings")
        var shouldBlock = false
        if (urlArr != null) {
            for (i in 0 until urlArr.length()) {
                if (urlArr.getJSONObject(i).optBoolean("shouldBlock", false)) {
                    shouldBlock = true
                }
            }
        }

        return CheckSummary(
            riskLevel = json.optString("riskLevel", "unable_to_determine"),
            warningLabel = defaultLabel,
            headline = json.optString("headline", ""),
            summary = json.optString("summary", ""),
            shouldBlockUrl = shouldBlock,
            evidenceTitles = titles,
            actions = actions
        )
    }
}
