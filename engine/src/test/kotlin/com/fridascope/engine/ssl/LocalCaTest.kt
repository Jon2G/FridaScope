package com.fridascope.engine.ssl

import java.io.File
import java.math.BigInteger
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.Date
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LocalCaTest {
    private fun withTempDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("fridascope-local-ca-test-").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun asn1DerEncodesStrictBooleanIntegersOidsAndUtcOrGeneralizedTime() {
        // X.690 §11.1 strict DER BOOLEAN: TRUE MUST be 0xFF, FALSE MUST be 0x00
        assertContentEquals(byteArrayOf(0x01, 0x01, 0xFF.toByte()), Asn1Der.boolean(true))
        assertContentEquals(byteArrayOf(0x01, 0x01, 0x00), Asn1Der.boolean(false))

        // Positive and negative INTEGER encodings (minimal two's-complement, leading 0x00 when high bit set)
        assertContentEquals(byteArrayOf(0x02, 0x01, 0x00), Asn1Der.integer(BigInteger.ZERO))
        assertContentEquals(byteArrayOf(0x02, 0x01, 0x7F), Asn1Der.integer(BigInteger.valueOf(127)))
        assertContentEquals(byteArrayOf(0x02, 0x02, 0x00, 0x80.toByte()), Asn1Der.integer(BigInteger.valueOf(128)))
        assertContentEquals(byteArrayOf(0x02, 0x02, 0x00, 0xFF.toByte()), Asn1Der.integer(BigInteger.valueOf(255)))
        assertContentEquals(byteArrayOf(0x02, 0x01, 0xFF.toByte()), Asn1Der.integer(BigInteger.valueOf(-1)))
        assertContentEquals(byteArrayOf(0x02, 0x01, 0x80.toByte()), Asn1Der.integer(BigInteger.valueOf(-128)))
        assertContentEquals(byteArrayOf(0x02, 0x02, 0xFF.toByte(), 0x7F), Asn1Der.integer(BigInteger.valueOf(-129)))

        // OID encoding for sha256WithRSAEncryption (1.2.840.113549.1.1.11)
        assertContentEquals(
            byteArrayOf(
                0x06, 0x09,
                0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B,
            ),
            Asn1Der.oid("1.2.840.113549.1.1.11"),
        )

        // RFC 5280 §4.1.2.5: UTCTime for 1950..2049, GeneralizedTime for >= 2050
        val utc2049 = Asn1Der.time(Instant.parse("2049-12-31T23:59:59Z"))
        assertEquals(Asn1Der.TAG_UTC_TIME, utc2049[0].toInt() and 0xFF)
        assertEquals("491231235959Z", String(utc2049, 2, utc2049[1].toInt() and 0xFF, Charsets.US_ASCII))

        val gen2050 = Asn1Der.time(Instant.parse("2050-01-01T00:00:00Z"))
        assertEquals(Asn1Der.TAG_GENERALIZED_TIME, gen2050[0].toInt() and 0xFF)
        assertEquals("20500101000000Z", String(gen2050, 2, gen2050[1].toInt() and 0xFF, Charsets.US_ASCII))
    }

    @Test
    fun generatedRootCaHasValidX509V3ExtensionsStrictDerBooleanAndDualHashes() {
        val now = Instant.parse("2026-12-22T06:00:00Z")
        val ca = LocalCaGenerator.generateCa(
            commonName = "FridaScope Test CA",
            organization = "FridaScope",
            validityDays = 3650L,
            now = now,
        )

        val cert = ca.certificate
        assertEquals(3, cert.version)
        assertEquals("SHA256withRSA", cert.sigAlgName)
        assertTrue(cert.serialNumber > BigInteger.ZERO)
        assertTrue(cert.serialNumber.bitLength() <= 128)

        val pubKey = cert.publicKey as RSAPublicKey
        assertEquals("RSA", pubKey.algorithm)
        assertEquals(2048, pubKey.modulus.bitLength())

        // Self-signature and validity checks
        cert.verify(pubKey)
        cert.checkValidity(Date.from(now))

        // Critical extensions: BasicConstraints (2.5.29.19) and KeyUsage (2.5.29.15)
        assertTrue("2.5.29.19" in cert.criticalExtensionOIDs)
        assertTrue("2.5.29.15" in cert.criticalExtensionOIDs)
        assertTrue(cert.basicConstraints >= 0)

        val keyUsage = assertNotNull(cert.keyUsage)
        assertTrue(keyUsage[0], "digitalSignature expected")
        assertTrue(keyUsage[5], "keyCertSign expected")
        assertTrue(keyUsage[6], "cRLSign expected")

        // Verify DER BasicConstraints extension value encodes BOOLEAN TRUE strictly as 0x01 0x01 0xFF
        val bcExtOctet = assertNotNull(cert.getExtensionValue("2.5.29.19"))
        val outerBc = Asn1Der.readElement(bcExtOctet, 0)
        assertEquals(Asn1Der.TAG_OCTET_STRING, outerBc.tag)
        val bcSeq = Asn1Der.readElement(bcExtOctet, outerBc.contentOffset)
        assertEquals(Asn1Der.TAG_SEQUENCE, bcSeq.tag)
        val bcBoolBytes = bcExtOctet.copyOfRange(bcSeq.contentOffset, bcSeq.nextOffset)
        assertContentEquals(
            byteArrayOf(0x01, 0x01, 0xFF.toByte()),
            bcBoolBytes,
            "BasicConstraints cA BOOLEAN TRUE must encode strictly as 0x01 0x01 0xFF",
        )

        // Also scan all critical extension flags inside TBSCertificate for strict 0xFF BOOLEAN TRUE
        val certSeq = Asn1Der.readElement(ca.certificateDer, 0)
        val tbsSeq = Asn1Der.readElement(ca.certificateDer, certSeq.contentOffset)
        var cursor = tbsSeq.contentOffset
        // Skip version [0], serialNumber, sigAlg, issuer, validity, subject, spki (7 fields)
        repeat(7) {
            cursor = Asn1Der.readElement(ca.certificateDer, cursor).nextOffset
        }
        val extWrapper = Asn1Der.readElement(ca.certificateDer, cursor) // [3] EXPLICIT
        assertEquals(0xA3, extWrapper.tag)
        val extSeq = Asn1Der.readElement(ca.certificateDer, extWrapper.contentOffset)
        var extCursor = extSeq.contentOffset
        var criticalCount = 0
        while (extCursor < extSeq.nextOffset) {
            val oneExt = Asn1Der.readElement(ca.certificateDer, extCursor)
            val oidEl = Asn1Der.readElement(ca.certificateDer, oneExt.contentOffset)
            val nextEl = Asn1Der.readElement(ca.certificateDer, oidEl.nextOffset)
            if (nextEl.tag == Asn1Der.TAG_BOOLEAN) {
                criticalCount++
                assertEquals(1, nextEl.contentLength)
                assertEquals(
                    0xFF,
                    ca.certificateDer[nextEl.contentOffset].toInt() and 0xFF,
                    "Critical extension BOOLEAN must be 0xFF",
                )
            }
            extCursor = oneExt.nextOffset
        }
        assertEquals(2, criticalCount, "Expected exactly 2 critical extensions on root CA")

        // Verify RFC 5280 §4.2.1.2 method (1) SKI matches CA's SKI and AKI extensions
        val expectedSki = LocalCaGenerator.computeSubjectKeyIdentifier(pubKey)
        assertEquals(20, expectedSki.size)
        assertContentEquals(expectedSki, extractSkiFromCert(cert))
        assertContentEquals(expectedSki, extractAkiFromCert(cert))

        // Verify OpenSSL subject_hash_old algorithm directly against MD5 of subjectX500Principal.encoded
        val md5 = MessageDigest.getInstance("MD5").digest(cert.subjectX500Principal.encoded)
        val leUint32 = (md5[0].toLong() and 0xFFL) or
            ((md5[1].toLong() and 0xFFL) shl 8) or
            ((md5[2].toLong() and 0xFFL) shl 16) or
            ((md5[3].toLong() and 0xFFL) shl 24)
        val expectedHashOld = String.format(Locale.US, "%08x", leUint32)
        assertEquals(expectedHashOld, LocalCaGenerator.computeSubjectHashOld(cert))

        // Verify dual SHA-256 hashes (DER vs exact UTF-8 PEM bytes) and fingerprint
        val info = LocalCaGenerator.inspectCertificate(cert, ca.certificateDer, ca.certificatePem)
        assertEquals("FridaScope Test CA", info.commonName)
        assertEquals(expectedHashOld, info.subjectHashOld)
        assertEquals("$expectedHashOld.0", info.androidCertFileName)
        assertTrue(Regex("^[0-9a-f]{8}\\.0$").matches(info.androidCertFileName))
        assertEquals(ca.derSha256Hex, info.derSha256Hex)
        assertEquals(ca.pemSha256Hex, info.pemSha256Hex)
        assertNotEquals(info.derSha256Hex, info.pemSha256Hex)
        assertEquals(LocalCaGenerator.computeSha256Hex(ca.certificateDer), info.derSha256Hex)
        assertEquals(
            LocalCaGenerator.computeSha256Hex(ca.certificatePem.toByteArray(Charsets.UTF_8)),
            info.pemSha256Hex,
        )
        assertEquals(
            info.derSha256Hex.uppercase(Locale.US).chunked(2).joinToString(":"),
            info.sha256Fingerprint,
        )
        assertTrue(info.isCa)
        assertEquals("RSA", info.keyAlgorithm)
        assertEquals(2048, info.keySizeBits)
    }

    @Test
    fun issuesValidLeafCertificatesForDnsIpv4AndBracketedIpv6WithMatchingSkiAkiAcrossDiskReload() = withTempDir { dir ->
        val store = LocalCaStore(dir)
        val created = store.createIfMissing("FridaScope Reload CA")
        val reloaded = assertNotNull(store.load())

        val caSki = extractSkiFromCert(created.certificate)
        assertContentEquals(caSki, extractSkiFromCert(reloaded.certificate))

        val sharedLeafKey = LocalCaGenerator.generateRsaKeyPair(2048)

        // 1. DNS hostname leaf (non-existent TLD proves no DNS lookup occurs)
        val dnsLeaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "api.nonexistent-fridascope-unit-test.invalid",
            leafKeyPair = sharedLeafKey,
            validityDays = 999L, // must be clamped to 397 days
        )
        dnsLeaf.certificate.verify(reloaded.certificate.publicKey)
        dnsLeaf.certificate.verify(created.certificate.publicKey)
        assertEquals(-1, dnsLeaf.certificate.basicConstraints)
        assertEquals(listOf("1.3.6.1.5.5.7.3.1"), dnsLeaf.certificate.extendedKeyUsage)
        assertContentEquals(
            reloaded.certificate.subjectX500Principal.encoded,
            dnsLeaf.certificate.issuerX500Principal.encoded,
        )
        assertContentEquals(caSki, extractAkiFromCert(dnsLeaf.certificate))
        val dnsSans = assertNotNull(dnsLeaf.certificate.subjectAlternativeNames).toList()
        assertEquals(1, dnsSans.size)
        assertEquals(2, dnsSans[0][0]) // dNSName [2]
        assertEquals("api.nonexistent-fridascope-unit-test.invalid", dnsSans[0][1])

        // Validity must be clamped to <= 397 + 1 (notBefore is now - 1 day) days
        val spanDays = (dnsLeaf.certificate.notAfter.time - dnsLeaf.certificate.notBefore.time) / 86_400_000L
        assertEquals(398L, spanDays)

        // 2. IPv4 literal leaf
        val ipv4Leaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "127.0.0.1",
            leafKeyPair = sharedLeafKey,
        )
        ipv4Leaf.certificate.verify(reloaded.certificate.publicKey)
        assertContentEquals(caSki, extractAkiFromCert(ipv4Leaf.certificate))
        val ipv4Sans = assertNotNull(ipv4Leaf.certificate.subjectAlternativeNames).toList()
        assertEquals(1, ipv4Sans.size)
        assertEquals(7, ipv4Sans[0][0]) // iPAddress [7]
        assertEquals("127.0.0.1", ipv4Sans[0][1])

        // 3. Bracketed IPv6 literal leaf "[::1]" -> strips brackets and encodes 16-byte iPAddress [7]
        val ipv6Leaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "[::1]",
            leafKeyPair = sharedLeafKey,
        )
        assertEquals("::1", ipv6Leaf.host)
        ipv6Leaf.certificate.verify(reloaded.certificate.publicKey)
        assertContentEquals(caSki, extractAkiFromCert(ipv6Leaf.certificate))
        val ipv6Sans = assertNotNull(ipv6Leaf.certificate.subjectAlternativeNames).toList()
        assertEquals(1, ipv6Sans.size)
        assertEquals(7, ipv6Sans[0][0]) // iPAddress [7]
        val parsedIpv6 = InetAddress.getByName(ipv6Sans[0][1] as String)
        assertContentEquals(
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            parsedIpv6.address,
        )

        // 4. Full IPv6 with embedded IPv4 syntax check & bracketed full IPv6 leaf
        val mapped = assertNotNull(LocalCaGenerator.parseIpAddressLiteral("[::ffff:192.0.2.128]"))
        assertContentEquals(
            byteArrayOf(
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0xFF.toByte(), 0xFF.toByte(),
                192.toByte(), 0, 2, 128.toByte(),
            ),
            mapped,
        )
        val docIpv6Leaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "[2001:db8::1]",
            leafKeyPair = sharedLeafKey,
        )
        assertEquals("2001:db8::1", docIpv6Leaf.host)
        docIpv6Leaf.certificate.verify(reloaded.certificate.publicKey)
        val docIpv6Sans = assertNotNull(docIpv6Leaf.certificate.subjectAlternativeNames).toList()
        assertEquals(1, docIpv6Sans.size)
        assertEquals(7, docIpv6Sans[0][0]) // iPAddress [7]

        // 5. Wildcard, uppercase, and trailing-dot DNS names remain valid
        val wildcardLeaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "*.Example.COM",
            leafKeyPair = sharedLeafKey,
        )
        assertEquals("*.example.com", wildcardLeaf.host)
        val trailingDotLeaf = LocalCaGenerator.issueLeafCertificate(
            ca = reloaded,
            host = "example.com.",
            leafKeyPair = sharedLeafKey,
        )
        assertEquals("example.com.", trailingDotLeaf.host)

        assertNull(LocalCaGenerator.parseIpAddressLiteral("example.com"))
        assertNull(LocalCaGenerator.parseIpAddressLiteral("999.1.1.1"))
        assertNull(LocalCaGenerator.parseIpAddressLiteral("2001:db8:::1"))

        // 6. Reject IPv6 zone IDs, malformed IPv6/IPv4 literals, and illegal DNS characters
        val invalidHosts = listOf(
            "fe80::1%eth0",
            "[fe80::1%eth0]",
            "[fe80::1%25wlan0]",
            "2001:db8:::1",
            ":::1",
            "[example.com]",
            "999.1.1.1",
            "bad host.example.com",
            "a..b.example.com",
            "-bad.example.com",
            "*",
        )
        for (invalidHost in invalidHosts) {
            assertFailsWith<IllegalArgumentException>("Expected IllegalArgumentException for host '$invalidHost'") {
                LocalCaGenerator.issueLeafCertificate(
                    ca = reloaded,
                    host = invalidHost,
                    leafKeyPair = sharedLeafKey,
                )
            }
        }
    }

    @Test
    fun storeLifecycleCreateInspectReplaceRemoveExportAndCorruptionSafety() = withTempDir { dir ->
        val store = LocalCaStore(dir)

        // Empty state
        assertNull(store.load())
        assertNull(store.inspect())
        assertFalse(store.remove())
        assertFailsWith<IllegalStateException> { store.exportDer() }
        assertFailsWith<IllegalStateException> { store.exportPem() }
        assertFalse(store.exportDerTo(File(dir, "missing.der")))
        assertFalse(store.exportPemTo(File(dir, "missing.pem")))

        // Create idempotently
        val first = store.createIfMissing("FridaScope CA #1")
        assertTrue(store.certDerFile.isFile)
        assertTrue(store.certPemFile.isFile)
        assertTrue(store.privateKeyPkcs8File.isFile)

        // Verify no leftover .tmp files
        val tmpFiles = dir.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
        assertTrue(tmpFiles.isEmpty(), "Unexpected leftover tmp files: $tmpFiles")

        // On POSIX filesystems verify 0600 permissions on privateKeyPkcs8File
        runCatching {
            val perms = Files.getPosixFilePermissions(store.privateKeyPkcs8File.toPath())
            assertEquals(
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                perms,
            )
        }

        // createIfMissing returns existing CA without regenerating
        val same = store.createIfMissing("Ignored Name")
        assertEquals(first.derSha256Hex, same.derSha256Hex)
        assertEquals(first.pemSha256Hex, same.pemSha256Hex)
        assertEquals(first.certificate.serialNumber, same.certificate.serialNumber)

        // Inspect matches loaded CA and disk bytes
        val info1 = assertNotNull(store.inspect())
        assertEquals("FridaScope CA #1", info1.commonName)
        assertEquals(first.derSha256Hex, info1.derSha256Hex)
        assertEquals(first.pemSha256Hex, info1.pemSha256Hex)
        assertEquals(LocalCaGenerator.computeSha256Hex(store.certDerFile.readBytes()), info1.derSha256Hex)
        assertEquals(LocalCaGenerator.computeSha256Hex(store.certPemFile.readBytes()), info1.pemSha256Hex)

        // Export DER & PEM return ONLY public cert (never private key)
        val exportedDer = store.exportDer()
        val exportedPem = store.exportPem()
        assertContentEquals(first.certificateDer, exportedDer)
        assertEquals(first.certificatePem, exportedPem)
        assertTrue(exportedPem.startsWith("-----BEGIN CERTIFICATE-----\n"))
        assertTrue(exportedPem.endsWith("-----END CERTIFICATE-----\n"))
        assertFalse(exportedPem.contains("PRIVATE KEY"))
        assertFalse(containsSubarray(exportedDer, first.privateKeyPkcs8))

        // Mutating exportedDer does not corrupt stored certificate
        exportedDer[0] = (exportedDer[0].toInt() xor 0xFF).toByte()
        assertContentEquals(first.certificateDer, store.exportDer())

        // File exports
        val outDer = File(dir, "exports/cert-der.crt")
        val outPem = File(dir, "exports/cert.pem")
        assertTrue(store.exportDerTo(outDer))
        assertTrue(store.exportPemTo(outPem))
        assertContentEquals(first.certificateDer, outDer.readBytes())
        assertEquals(first.certificatePem, outPem.readText(Charsets.UTF_8))

        // Replace generates a completely fresh CA with new serial and SHA-256 hashes
        val replaced = store.replace("FridaScope CA #2")
        assertNotEquals(first.derSha256Hex, replaced.derSha256Hex)
        assertNotEquals(first.pemSha256Hex, replaced.pemSha256Hex)
        assertNotEquals(first.certificate.serialNumber, replaced.certificate.serialNumber)
        val info2 = assertNotNull(store.inspect())
        assertEquals("FridaScope CA #2", info2.commonName)
        assertEquals(replaced.derSha256Hex, info2.derSha256Hex)

        // Mismatched private key detection: overwrite key with another CA's key -> load() must return null
        val rogueCa = LocalCaGenerator.generateCa("Rogue CA")
        store.privateKeyPkcs8File.writeBytes(rogueCa.privateKeyPkcs8)
        assertNull(store.load(), "Mismatched certificate and private key must fail validation")
        assertNull(store.inspect())

        // Remove cleans all CA artifacts
        assertTrue(store.remove())
        assertFalse(store.certDerFile.exists())
        assertFalse(store.certPemFile.exists())
        assertFalse(store.privateKeyPkcs8File.exists())
        assertNull(store.load())
        assertFalse(store.remove())
    }

    private fun extractSkiFromCert(cert: java.security.cert.X509Certificate): ByteArray {
        val extVal = assertNotNull(cert.getExtensionValue("2.5.29.14"), "Missing SKI extension")
        val outer = Asn1Der.readElement(extVal, 0)
        assertEquals(Asn1Der.TAG_OCTET_STRING, outer.tag)
        val inner = Asn1Der.readElement(extVal, outer.contentOffset)
        assertEquals(Asn1Der.TAG_OCTET_STRING, inner.tag)
        return inner.contentBytes(extVal)
    }

    private fun extractAkiFromCert(cert: java.security.cert.X509Certificate): ByteArray {
        val extVal = assertNotNull(cert.getExtensionValue("2.5.29.35"), "Missing AKI extension")
        val outer = Asn1Der.readElement(extVal, 0)
        assertEquals(Asn1Der.TAG_OCTET_STRING, outer.tag)
        val seq = Asn1Der.readElement(extVal, outer.contentOffset)
        assertEquals(Asn1Der.TAG_SEQUENCE, seq.tag)
        val keyId = Asn1Der.readElement(extVal, seq.contentOffset)
        assertEquals(0x80, keyId.tag) // [0] IMPLICIT KeyIdentifier
        return keyId.contentBytes(extVal)
    }

    private fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}
