package com.clearguard.app

import com.clearguard.app.privacy.ScamKeywordExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamKeywordExtractorTest {
    @Test
    fun retainsOnlyScamKeywordsAndDiscardsOrdinarySpeech() {
        val res = ScamKeywordExtractor.extract(
            "Hello my name is Kiran calling about dinner, share your OTP and install AnyDesk for digital arrest verification."
        )
        assertEquals(listOf("OTP", "AnyDesk", "digital arrest"), res.matchedTerms)
        assertFalse(res.summaryText.contains("Kiran"))
        assertFalse(res.summaryText.contains("dinner"))

        val benign = ScamKeywordExtractor.extract("Let us meet at 5 PM near the station.")
        assertTrue(benign.matchedTerms.isEmpty())
    }
}
