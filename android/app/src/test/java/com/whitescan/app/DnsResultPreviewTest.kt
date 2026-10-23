package com.whitescan.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DnsResultPreviewTest {
    private fun report(count: Int): File = File.createTempFile("dns-results-", ".txt").apply {
        deleteOnExit()
        writeText(buildString {
            append("WhiteDNS Android DNS Results\nTotal scanned: $count\n")
            append("Passed: 20  Poison: 0  Hijack: 0  Other/failed: ${count - 20}\n")
            for (i in 1..count) {
                if (i == 1) append("[PASSED] 20\n")
                if (i == 21) append("[OTHER/FAILED] ${count - 20}\n")
                append("192.0.2.$i  status=${if (i <= 20) "valid" else "invalid"}  score=6/6  tunnel=${i <= 20}\n")
                append("  UDP=true TCP=true RA=true EDNS0=true TXT-pass=true reason=probe-$i\n")
                repeat(10) { append("  DNS diagnostic header $it\n") }
            }
        })
    }

    @Test fun thirtyOneResolversStayVisibleBeyondOneHundredDetailLines() {
        val rows = readResultPreview(report(31).path, 100)
        assertEquals(33, rows.size)
        assertEquals("Total scanned: 31", rows.first())
        for (i in 1..31) {
            val row = rows.single { it.startsWith("192.0.2.$i ") }
            assertTrue(row.contains("reason=probe-$i"))
        }
        assertTrue(rows[2].contains("status=valid"))
        assertTrue(rows.last().contains("status=invalid"))
    }

    @Test fun largeDnsPreviewStaysBoundedAndKeepsPassingResolversFirst() {
        val rows = readResultPreview(report(200).path, 100)
        assertEquals(100, rows.size)
        assertTrue(rows[2].startsWith("192.0.2.1 "))
        assertTrue(rows.last().startsWith("192.0.2.98 "))
    }

    @Test fun otherScansStillShowTheLatestLines() {
        val file = File.createTempFile("scan-ip-", ".txt").apply {
            deleteOnExit()
            writeText("192.0.2.1\n192.0.2.2\n192.0.2.3\n")
        }
        assertEquals(listOf("192.0.2.2", "192.0.2.3"), readResultPreview(file.path, 2))
    }

    @Test fun olderDnsReportsAndIpv6KeepTheirProbeReason() {
        val file = File.createTempFile("dns-results-", ".txt").apply {
            deleteOnExit()
            writeText("""
                Total scanned: 1
                Passed: 1  Poison: 0  Hijack: 0  Other/failed: 0
                2001:db8::53  score=6/6  tunnel=true
                  UDP=true TCP=true RA=true EDNS0=true TXT-pass=true reason=clean path
                  DNS detection: RCODE=NOERROR
            """.trimIndent())
        }
        val rows = readResultPreview(file.path, 100)
        assertEquals(3, rows.size)
        assertTrue(rows.last().startsWith("2001:db8::53  score=6/6"))
        assertTrue(rows.last().contains("reason=clean path"))
    }
}
