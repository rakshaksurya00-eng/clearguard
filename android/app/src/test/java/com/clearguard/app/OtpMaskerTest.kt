package com.clearguard.app

import com.clearguard.app.privacy.OtpMasker
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OtpMaskerTest {
    @Test
    fun masksContextualOtpWithoutKeepingRawDigits() {
        val res = OtpMasker.mask("Your SBI OTP for Rs 500 is 482910. Do not share.")
        assertTrue(res.hasOtp)
        assertFalse(res.maskedText.contains("482910"))
        assertTrue(res.maskedText.contains("[REDACTED-OTP]"))
    }
}
