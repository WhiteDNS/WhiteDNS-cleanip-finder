package com.whitescan.app

import org.junit.Assert.assertThrows
import org.junit.Test

class ScanValidationTest {
    @Test fun disabledEndToEndTestAllowsBlankSettings() {
        validateDNSTTSettings(false, "", "")
    }

    @Test fun enabledEndToEndTestRequiresDomain() {
        assertThrows(IllegalArgumentException::class.java) {
            validateDNSTTSettings(true, "  ", "a".repeat(64))
        }
    }

    @Test fun enabledEndToEndTestRequiresPublicKey() {
        assertThrows(IllegalArgumentException::class.java) {
            validateDNSTTSettings(true, "t.example.com", "")
        }
    }

    @Test fun publicKeyMustHaveExactlySixtyFourHexCharacters() {
        for (key in listOf("a".repeat(63), "a".repeat(65), "z".repeat(64))) {
            assertThrows(IllegalArgumentException::class.java) {
                validateDNSTTSettings(true, "t.example.com", key)
            }
        }
    }

    @Test fun validPublicKeyAllowsUppercaseAndSurroundingWhitespace() {
        validateDNSTTSettings(true, " t.example.com ", "  ${"0123456789ABCDEF".repeat(4)}\n")
    }
}
