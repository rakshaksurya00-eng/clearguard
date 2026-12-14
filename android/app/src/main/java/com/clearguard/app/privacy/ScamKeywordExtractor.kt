package com.clearguard.app.privacy

data class ScamKeywordMatchResult(
    val matchedTerms: List<String>,
    val matchedCategories: List<String>,
    val summaryText: String
)

/**
 * Extracts ONLY specific scam-trigger keywords/phrases from transient speech text
 * so ordinary conversation is discarded immediately and never persisted.
 */
object ScamKeywordExtractor {
    private val rules: List<Pair<String, Regex>> = listOf(
        "OTP / PIN / Remote Access" to Regex(
            """\b(?:otp|one[- ]time\s+pass(?:word|code)|upi\s*pin|mpin|cvv|cvc|password|passcode|anydesk|teamviewer|quicksupport|rustdesk|screen\s*shar(?:e|ing))\b""",
            RegexOption.IGNORE_CASE
        ),
        "Money / QR / Payment Demand" to Regex(
            """\b(?:transfer\s+(?:money|funds)|send\s+money|scan\s+(?:a\s+|this\s+)?qr|collect\s+request|gift\s*card|processing\s+fee|crypto\s+transfer)\b""",
            RegexOption.IGNORE_CASE
        ),
        "Arrest / Closure Threat" to Regex(
            """\b(?:digital\s+arrest|arrest\s+warrant|cbi|ncb|enforcement\s+directorate|police\s+case|illegal\s+parcel|customs\s+seized|account\s+(?:will\s+be\s+)?(?:closed|blocked|frozen)|sim\s+(?:will\s+be\s+)?disconnected|trai\s+notice|kyc\s+(?:expired|blocked|suspended))\b""",
            RegexOption.IGNORE_CASE
        ),
        "Secrecy / Urgency Pressure" to Regex(
            """\b(?:stay\s+on\s+(?:the\s+)?(?:call|video|skype|whatsapp)|do\s+not\s+(?:hang\s+up|tell\s+anyone)|keep\s+(?:it|this)\s+secret|act\s+immediately)\b""",
            RegexOption.IGNORE_CASE
        ),
        "Authority / Brand Impersonation" to Regex(
            """\b(?:bank\s+(?:officer|manager|security|kyc)|income\s+tax|fedex|dhl|bluedart|family\s+emergency)\b""",
            RegexOption.IGNORE_CASE
        )
    )

    fun extract(text: String): ScamKeywordMatchResult {
        val terms = mutableListOf<String>()
        val categories = mutableListOf<String>()
        val seen = mutableSetOf<String>()

        for ((category, regex) in rules) {
            val matches = regex.findAll(text).map { it.value.trim() }.toList()
            if (matches.isNotEmpty()) {
                if (!categories.contains(category)) {
                    categories.add(category)
                }
                for (m in matches) {
                    val key = m.lowercase()
                    if (key.isNotEmpty() && seen.add(key)) {
                        terms.add(m)
                    }
                }
            }
        }

        val summary = if (terms.isNotEmpty()) {
            "Matched scam keywords only: ${terms.joinToString(", ")}"
        } else {
            "No scam-trigger keywords detected (non-scam speech discarded)."
        }

        return ScamKeywordMatchResult(
            matchedTerms = terms,
            matchedCategories = categories,
            summaryText = summary
        )
    }
}
