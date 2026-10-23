package com.whitescan.app

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class SavedResultCountTest {
    private fun file(prefix: String, text: String) = File.createTempFile(prefix, ".txt").apply {
        deleteOnExit()
        writeText(text)
    }

    @Test fun dnsReportUsesPassedCountInsteadOfHeaderAndDetailLines() {
        val report = file("dns-results-", """
            WhiteDNS Android DNS Results
            Total scanned: 31
            Passed: 20  Poison: 1  Hijack: 1  Other/failed: 9
            [PASSED] 20
            178.252.178.210  score=6/6  tunnel=true
              UDP=true TCP=true RA=true
            [OTHER/FAILED] 9
        """.trimIndent())
        assertEquals(20, countSavedResults(report.path))
    }

    @Test fun dnsReportWithNoPassingResolversStaysZero() {
        val report = file("dns-results-", "Total scanned: 31\nPassed: 0  Poison: 0  Hijack: 0  Other/failed: 31\n")
        assertEquals(0, countSavedResults(report.path))
    }

    @Test fun ordinaryResultAndRawDnsFilesCountNonBlankLines() {
        val text = "178.252.178.210\n\n178.252.143.133\n"
        assertEquals(2, countSavedResults(file("scan-ip-", text).path))
        assertEquals(2, countSavedResults(file("dns-passed-raw-", text).path))
    }
}
