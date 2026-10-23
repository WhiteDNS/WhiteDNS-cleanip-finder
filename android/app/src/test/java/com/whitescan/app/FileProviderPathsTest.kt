package com.whitescan.app

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

class FileProviderPathsTest {
    @Test fun dnsResultsCanBeSharedFromEveryScanStorageLocation() {
        val document = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File("src/main/res/xml/filepaths.xml"))
        val roots = document.documentElement.childNodes
        val configured = (0 until roots.length).mapNotNull { index ->
            (roots.item(index) as? Element)?.let { it.tagName to it.getAttribute("path") }
        }.toSet()
        assertTrue("App-specific external DNS results need a FileProvider root",
            ("external-files-path" to "WhiteDNS Scanner/dns scan/") in configured)
        assertTrue("Internal fallback DNS results need a FileProvider root",
            ("files-path" to "WhiteDNS Scanner/dns scan/") in configured)
        assertTrue("Public-storage results need a FileProvider root",
            ("external-path" to "WhiteDNS Scanner/") in configured)
    }
}
