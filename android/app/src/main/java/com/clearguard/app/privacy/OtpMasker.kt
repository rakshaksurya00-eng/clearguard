package com.clearguard.app.privacy

data class MaskResult(
    val maskedText: String,
    val hasOtp: Boolean
)

/**
 * Masks OTP codes, card numbers, and explicit credential values on-device before previewing or sending.
 */
object OtpMasker {
    private val prefixedOtpRegex = Regex("""\b([A-Za-z]{1,3}-)(\d{4,8})\b""")
    private val contextualOtpRegex = Regex(
        """\b((?:otp|one[- ]time[- ]pass(?:word|code)?|verification\s+code|security\s+code|passcode|login\s+code|2fa\s+code|pin)(?:\s+(?:for|to|of)\b[^.!?\n]{0,60}?)?\s*(?:is|:|=|-)?\s*)(\d{4,8})\b""",
        RegexOption.IGNORE_CASE
    )
    private val suffixOtpRegex = Regex(
        """\b(\d{4,8})(\s+(?:is\s+your\s+(?:otp|one[- ]time\s+pass(?:word|code)?|verification\s+code|security\s+code)))""",
        RegexOption.IGNORE_CASE
    )
    private val cardRegex = Regex("""\b(?:\d[ -]?){13,19}\b""")

    fun mask(input: String): MaskResult {
        var out = input
        var otpFound = false

        out = prefixedOtpRegex.replace(out) { m ->
            otpFound = true
            "${m.groupValues[1]}[REDACTED-OTP]"
        }
        out = contextualOtpRegex.replace(out) { m ->
            otpFound = true
            "${m.groupValues[1]}[REDACTED-OTP]"
        }
        out = suffixOtpRegex.replace(out) { m ->
            otpFound = true
            "[REDACTED-OTP]${m.groupValues[2]}"
        }
        out = cardRegex.replace(out) { m ->
            val digits = m.value.filter { it.isDigit() }
            if (digits.length in 13..19) "[REDACTED-CARD]" else m.value
        }

        val mentionsOtp = Regex("""\b(otp|one[- ]time\s+pass(?:word|code)|verification\s+code)\b""", RegexOption.IGNORE_CASE)
            .containsMatchIn(input)

        return MaskResult(
            maskedText = out,
            hasOtp = otpFound || mentionsOtp
        )
    }
}
