package com.whitescan.app

// Check optional DNSTT settings before starting the preceding DNS scan. Missing
// server credentials are configuration errors, not resolver test failures.
internal fun validateDNSTTSettings(enabled: Boolean, domain: String, publicKey: String) {
    if (!enabled) return
    require(domain.isNotBlank()) { "Enter your DNSTT server domain for the end-to-end test" }
    require(Regex("[0-9a-fA-F]{64}").matches(publicKey.trim())) {
        "Enter your DNSTT server's 64-character hex public key for the end-to-end test"
    }
}
