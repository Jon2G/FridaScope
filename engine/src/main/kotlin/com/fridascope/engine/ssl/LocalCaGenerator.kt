package com.fridascope.engine.ssl

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.IDN
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Locale

data class LocalCaMaterial(
    val certificate: X509Certificate,
    val privateKey: PrivateKey,
    val certificateDer: ByteArray,
    val certificatePem: String,
    val privateKeyPkcs8: ByteArray,
    val derSha256Hex: String,
    val pemSha256Hex: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LocalCaMaterial) return false
        return certificate == other.certificate &&
            privateKey == other.privateKey &&
            certificateDer.contentEquals(other.certificateDer) &&
            certificatePem == other.certificatePem &&
            privateKeyPkcs8.contentEquals(other.privateKeyPkcs8) &&
            derSha256Hex == other.derSha256Hex &&
            pemSha256Hex == other.pemSha256Hex
    }

    override fun hashCode(): Int {
        var result = certificate.hashCode()
        result = 31 * result + privateKey.hashCode()
        result = 31 * result + certificateDer.contentHashCode()
        result = 31 * result + certificatePem.hashCode()
        result = 31 * result + privateKeyPkcs8.contentHashCode()
        result = 31 * result + derSha256Hex.hashCode()
        result = 31 * result + pemSha256Hex.hashCode()
        return result
    }
}

data class CaCertificateInfo(
    val subjectDn: String,
    val issuerDn: String,
    val commonName: String,
    val serialHex: String,
    val sha256Fingerprint: String,
    val derSha256Hex: String,
    val pemSha256Hex: String,
    val subjectHashOld: String,
    val androidCertFileName: String,
    val notBeforeIso: String,
    val notAfterIso: String,
    val keyAlgorithm: String,
    val keySizeBits: Int,
    val isCa: Boolean,
)

data class IssuedLeafCertificate(
    val host: String,
    val certificate: X509Certificate,
    val privateKey: PrivateKey,
    val certificateDer: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IssuedLeafCertificate) return false
        return host == other.host &&
            certificate == other.certificate &&
            privateKey == other.privateKey &&
            certificateDer.contentEquals(other.certificateDer)
    }

    override fun hashCode(): Int {
        var result = host.hashCode()
        result = 31 * result + certificate.hashCode()
        result = 31 * result + privateKey.hashCode()
        result = 31 * result + certificateDer.contentHashCode()
        return result
    }
}

/**
 * Pure Java 17 JCA + ASN.1 DER X.509 v3 root CA and dynamic SAN leaf certificate generator.
 */
object LocalCaGenerator {
    const val DEFAULT_COMMON_NAME: String = "FridaScope Local CA"
    const val DEFAULT_ORGANIZATION: String = "FridaScope"
    const val DEFAULT_CA_VALIDITY_DAYS: Long = 3650L
    const val DEFAULT_LEAF_VALIDITY_DAYS: Long = 365L
    const val MAX_LEAF_VALIDITY_DAYS: Long = 397L

    private const val OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
    private const val OID_COMMON_NAME = "2.5.4.3"
    private const val OID_ORGANIZATION = "2.5.4.10"
    private const val OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
    private const val OID_KEY_USAGE = "2.5.29.15"
    private const val OID_SUBJECT_ALT_NAME = "2.5.29.17"
    private const val OID_BASIC_CONSTRAINTS = "2.5.29.19"
    private const val OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
    private const val OID_EXTENDED_KEY_USAGE = "2.5.29.37"
    private const val OID_EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

    private val ANDROID_CERT_FILENAME_REGEX = Regex("^[0-9a-f]{8}\\.0$")
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val UPPER_HEX_CHARS = "0123456789ABCDEF".toCharArray()
    private val secureRandom = SecureRandom()

    fun generateRsaKeyPair(keySizeBits: Int = 2048): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(keySizeBits, secureRandom)
        return generator.generateKeyPair()
    }

    fun generateCa(
        commonName: String = DEFAULT_COMMON_NAME,
        organization: String = DEFAULT_ORGANIZATION,
        validityDays: Long = DEFAULT_CA_VALIDITY_DAYS,
        now: Instant = Instant.now(),
    ): LocalCaMaterial {
        val trimmedCn = commonName.trim()
        require(trimmedCn.isNotEmpty()) { "CA commonName must not be blank" }
        require(validityDays >= 1L) { "CA validityDays must be >= 1, got $validityDays" }

        val keyPair = generateRsaKeyPair(2048)
        val serialNumber = generatePositiveSerialNumber()
        val notBefore = now.minus(Duration.ofDays(1))
        val notAfter = now.plus(Duration.ofDays(validityDays))

        val subjectDer = buildDistinguishedName(commonName = trimmedCn, organization = organization.trim())
        val skiBytes = computeSubjectKeyIdentifier(keyPair.public)

        // BasicConstraints (2.5.29.19), critical = true, CA:TRUE (strict DER 0xFF)
        val basicConstraintsExt = buildExtension(
            oid = OID_BASIC_CONSTRAINTS,
            critical = true,
            value = Asn1Der.sequence(Asn1Der.boolean(true)),
        )
        // KeyUsage (2.5.29.15), critical = true: digitalSignature (0) | keyCertSign (5) | cRLSign (6) => 0x86, unused=1
        val keyUsageExt = buildExtension(
            oid = OID_KEY_USAGE,
            critical = true,
            value = Asn1Der.bitString(byteArrayOf(0x86.toByte()), unusedBits = 1),
        )
        // SubjectKeyIdentifier (2.5.29.14), critical = false: OCTET STRING(skiBytes)
        val skiExt = buildExtension(
            oid = OID_SUBJECT_KEY_IDENTIFIER,
            critical = false,
            value = Asn1Der.octetString(skiBytes),
        )
        // AuthorityKeyIdentifier (2.5.29.35), critical = false: SEQUENCE { [0] IMPLICIT skiBytes }
        val akiExt = buildExtension(
            oid = OID_AUTHORITY_KEY_IDENTIFIER,
            critical = false,
            value = Asn1Der.sequence(Asn1Der.implicitTag(0, skiBytes, constructed = false)),
        )

        val certDer = buildSignedX509V3Certificate(
            serialNumber = serialNumber,
            issuerDer = subjectDer,
            subjectDer = subjectDer,
            notBefore = notBefore,
            notAfter = notAfter,
            subjectPublicKeyInfoDer = keyPair.public.encoded,
            extensions = listOf(basicConstraintsExt, keyUsageExt, skiExt, akiExt),
            signingPrivateKey = keyPair.private,
        )

        val certificate = parseX509Certificate(certDer)
        certificate.verify(keyPair.public)

        val pem = toPem(certDer)
        val pkcs8 = keyPair.private.encoded
        return LocalCaMaterial(
            certificate = certificate,
            privateKey = keyPair.private,
            certificateDer = certDer,
            certificatePem = pem,
            privateKeyPkcs8 = pkcs8,
            derSha256Hex = computeSha256Hex(certDer),
            pemSha256Hex = computeSha256Hex(pem.toByteArray(Charsets.UTF_8)),
        )
    }

    fun issueLeafCertificate(
        ca: LocalCaMaterial,
        host: String,
        leafKeyPair: KeyPair = generateRsaKeyPair(2048),
        validityDays: Long = DEFAULT_LEAF_VALIDITY_DAYS,
        now: Instant = Instant.now(),
    ): IssuedLeafCertificate {
        val trimmedRaw = host.trim()
        val wasBracketed = trimmedRaw.startsWith("[") && trimmedRaw.endsWith("]") && trimmedRaw.length > 2
        val normalizedHost = normalizeHost(host)
        val clampedValidityDays = validityDays.coerceIn(1L, MAX_LEAF_VALIDITY_DAYS)

        val ipBytes = parseIpAddressLiteral(normalizedHost)
        if (wasBracketed && ipBytes == null) {
            throw IllegalArgumentException("Invalid bracketed IP literal host: '$host'")
        }
        val sanHost = if (ipBytes != null) {
            normalizedHost
        } else {
            toAsciiDnsName(normalizedHost)
        }

        val serialNumber = generatePositiveSerialNumber()
        val notBefore = now.minus(Duration.ofDays(1))
        val notAfter = now.plus(Duration.ofDays(clampedValidityDays))

        val issuerDer = ca.certificate.subjectX500Principal.encoded
        val subjectDer = buildDistinguishedName(commonName = sanHost, organization = "")
        val caSkiBytes = computeSubjectKeyIdentifier(ca.certificate.publicKey)

        // BasicConstraints (2.5.29.19), critical = true, cA = false (omitted per DER DEFAULT)
        val basicConstraintsExt = buildExtension(
            oid = OID_BASIC_CONSTRAINTS,
            critical = true,
            value = Asn1Der.sequence(),
        )
        // KeyUsage (2.5.29.15), critical = true: digitalSignature (0) | keyEncipherment (2) => 0xA0, unused=5
        val keyUsageExt = buildExtension(
            oid = OID_KEY_USAGE,
            critical = true,
            value = Asn1Der.bitString(byteArrayOf(0xA0.toByte()), unusedBits = 5),
        )
        // ExtendedKeyUsage (2.5.29.37), critical = false: serverAuth
        val ekuExt = buildExtension(
            oid = OID_EXTENDED_KEY_USAGE,
            critical = false,
            value = Asn1Der.sequence(Asn1Der.oid(OID_EKU_SERVER_AUTH)),
        )
        // SubjectAlternativeName (2.5.29.17), critical = false: [7] iPAddress or [2] dNSName
        val sanEntry = if (ipBytes != null) {
            Asn1Der.implicitTag(7, ipBytes, constructed = false)
        } else {
            Asn1Der.implicitTag(2, sanHost.toByteArray(Charsets.US_ASCII), constructed = false)
        }
        val sanExt = buildExtension(
            oid = OID_SUBJECT_ALT_NAME,
            critical = false,
            value = Asn1Der.sequence(sanEntry),
        )
        // AuthorityKeyIdentifier (2.5.29.35), critical = false: SEQUENCE { [0] IMPLICIT caSkiBytes }
        val akiExt = buildExtension(
            oid = OID_AUTHORITY_KEY_IDENTIFIER,
            critical = false,
            value = Asn1Der.sequence(Asn1Der.implicitTag(0, caSkiBytes, constructed = false)),
        )

        val certDer = buildSignedX509V3Certificate(
            serialNumber = serialNumber,
            issuerDer = issuerDer,
            subjectDer = subjectDer,
            notBefore = notBefore,
            notAfter = notAfter,
            subjectPublicKeyInfoDer = leafKeyPair.public.encoded,
            extensions = listOf(basicConstraintsExt, keyUsageExt, ekuExt, sanExt, akiExt),
            signingPrivateKey = ca.privateKey,
        )

        val certificate = parseX509Certificate(certDer)
        certificate.verify(ca.certificate.publicKey)

        return IssuedLeafCertificate(
            host = sanHost,
            certificate = certificate,
            privateKey = leafKeyPair.private,
            certificateDer = certDer,
        )
    }

    fun inspectCertificate(
        certificate: X509Certificate,
        certificateDer: ByteArray = certificate.encoded,
        certificatePem: String = toPem(certificateDer),
    ): CaCertificateInfo {
        val subjectHashOld = computeSubjectHashOld(certificate)
        val androidFileName = "$subjectHashOld.0"
        require(ANDROID_CERT_FILENAME_REGEX.matches(androidFileName)) {
            "Unexpected Android cert filename: $androidFileName"
        }
        val keySizeBits = when (val pub = certificate.publicKey) {
            is RSAPublicKey -> pub.modulus.bitLength()
            is ECPublicKey -> pub.params.order.bitLength()
            else -> 0
        }
        val serialHexRaw = certificate.serialNumber.toString(16).uppercase(Locale.US)
        val serialHex = if (serialHexRaw.length % 2 == 1) "0$serialHexRaw" else serialHexRaw

        return CaCertificateInfo(
            subjectDn = certificate.subjectX500Principal.name,
            issuerDn = certificate.issuerX500Principal.name,
            commonName = extractCommonName(certificate),
            serialHex = serialHex,
            sha256Fingerprint = computeSha256Fingerprint(certificateDer),
            derSha256Hex = computeSha256Hex(certificateDer),
            pemSha256Hex = computeSha256Hex(certificatePem.toByteArray(Charsets.UTF_8)),
            subjectHashOld = subjectHashOld,
            androidCertFileName = androidFileName,
            notBeforeIso = certificate.notBefore.toInstant().toString(),
            notAfterIso = certificate.notAfter.toInstant().toString(),
            keyAlgorithm = certificate.publicKey.algorithm,
            keySizeBits = keySizeBits,
            isCa = certificate.basicConstraints >= 0,
        )
    }

    /**
     * Computes RFC 5280 §4.2.1.2 method (1) Subject Key Identifier:
     * SHA-1 of the raw subjectPublicKey BIT STRING value bytes (excluding tag, length,
     * and the leading unused-bits octet) extracted from SubjectPublicKeyInfo DER.
     */
    fun computeSubjectKeyIdentifier(publicKey: PublicKey): ByteArray {
        val spki = publicKey.encoded
        val outerSeq = Asn1Der.readElement(spki, 0)
        require(outerSeq.tag == Asn1Der.TAG_SEQUENCE) {
            "Expected SPKI SEQUENCE (0x30), got 0x${outerSeq.tag.toString(16)}"
        }
        val algId = Asn1Der.readElement(spki, outerSeq.contentOffset)
        require(algId.tag == Asn1Der.TAG_SEQUENCE) {
            "Expected AlgorithmIdentifier SEQUENCE (0x30), got 0x${algId.tag.toString(16)}"
        }
        val bitString = Asn1Der.readElement(spki, algId.nextOffset)
        require(bitString.tag == Asn1Der.TAG_BIT_STRING && bitString.contentLength >= 1) {
            "Expected subjectPublicKey BIT STRING (0x03), got 0x${bitString.tag.toString(16)}"
        }
        val unusedBits = spki[bitString.contentOffset].toInt() and 0xFF
        require(unusedBits in 0..7) { "Invalid BIT STRING unused bits: $unusedBits" }

        val md = MessageDigest.getInstance("SHA-1")
        md.update(spki, bitString.contentOffset + 1, bitString.contentLength - 1)
        return md.digest()
    }

    /**
     * Computes OpenSSL legacy `subject_hash_old` (used by Android CA stores `<hash>.0`):
     * MD5 of X509Certificate.subjectX500Principal.encoded, first 4 bytes as little-endian
     * unsigned 32-bit integer formatted as 8 lowercase hex characters.
     */
    fun computeSubjectHashOld(certificate: X509Certificate): String {
        val md5 = MessageDigest.getInstance("MD5").digest(certificate.subjectX500Principal.encoded)
        val value = (md5[0].toLong() and 0xFFL) or
            ((md5[1].toLong() and 0xFFL) shl 8) or
            ((md5[2].toLong() and 0xFFL) shl 16) or
            ((md5[3].toLong() and 0xFFL) shl 24)
        return String.format(Locale.US, "%08x", value)
    }

    fun computeSha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val chars = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            chars[i * 2] = HEX_CHARS[v ushr 4]
            chars[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(chars)
    }

    fun computeSha256Fingerprint(der: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(der)
        val sb = StringBuilder(digest.size * 3 - 1)
        for (i in digest.indices) {
            if (i > 0) sb.append(':')
            val v = digest[i].toInt() and 0xFF
            sb.append(UPPER_HEX_CHARS[v ushr 4])
            sb.append(UPPER_HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun toPem(der: ByteArray): String {
        val base64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder(base64.length + 80)
        sb.append("-----BEGIN CERTIFICATE-----\n")
        var idx = 0
        while (idx < base64.length) {
            val end = minOf(idx + 64, base64.length)
            sb.append(base64, idx, end)
            sb.append('\n')
            idx = end
        }
        sb.append("-----END CERTIFICATE-----\n")
        return sb.toString()
    }

    fun parseX509Certificate(der: ByteArray): X509Certificate {
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /**
     * Normalizes a host string for leaf certificate issuance: trims whitespace and strips
     * optional IPv6 square brackets (e.g. "[::1]" -> "::1"). Never performs DNS lookups.
     */
    fun normalizeHost(rawHost: String): String {
        val trimmed = rawHost.trim()
        require(trimmed.isNotEmpty()) { "Host must not be blank" }
        val unbracketed = if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length > 2) {
            trimmed.substring(1, trimmed.length - 1).trim()
        } else {
            trimmed
        }
        require(unbracketed.isNotEmpty()) { "Host must not be blank" }
        require(unbracketed.none { it.code < 0x20 || it.code == 0x7F }) {
            "Host contains illegal control characters"
        }
        return unbracketed
    }

    /**
     * Purely syntactic IPv4 / IPv6 address parser returning raw 4-byte or 16-byte network
     * order bytes, or null for DNS hostnames. Never triggers DNS lookups.
     */
    fun parseIpAddressLiteral(host: String): ByteArray? {
        val candidate = if (host.startsWith("[") && host.endsWith("]") && host.length > 2) {
            host.substring(1, host.length - 1)
        } else {
            host
        }
        if (candidate.isEmpty()) return null
        if (':' in candidate) {
            return parseIpv6Literal(candidate)
        }
        return parseIpv4Literal(candidate)
    }

    private fun parseIpv4Literal(input: String): ByteArray? {
        val parts = input.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            var value = 0
            for (ch in part) {
                if (ch !in '0'..'9') return null
                value = value * 10 + (ch - '0')
            }
            if (value > 255) return null
            out[i] = value.toByte()
        }
        return out
    }

    private fun parseIpv6Literal(input: String): ByteArray? {
        // Reject zone indices or illegal characters early
        if ('%' in input || ' ' in input) return null
        val doubleColonIndex = input.indexOf("::")
        if (doubleColonIndex >= 0 && input.indexOf("::", doubleColonIndex + 2) >= 0) {
            return null // At most one "::" compression is valid
        }

        // Handle optional embedded IPv4 suffix (e.g. ::ffff:127.0.0.1)
        var embeddedIpv4: ByteArray? = null
        val working: String = if ('.' in input) {
            val lastColon = input.lastIndexOf(':')
            if (lastColon < 0) return null
            val v4Tail = input.substring(lastColon + 1)
            val parsedV4 = parseIpv4Literal(v4Tail) ?: return null
            embeddedIpv4 = parsedV4
            if (lastColon > 0 && input[lastColon - 1] == ':') {
                // Ends with "::1.2.3.4" -> preserve "::"
                input.substring(0, lastColon + 1)
            } else {
                input.substring(0, lastColon)
            }
        } else {
            input
        }

        val targetGroups = if (embeddedIpv4 != null) 6 else 8
        val groups = IntArray(8)

        if (doubleColonIndex >= 0) {
            val splitIdx = working.indexOf("::")
            val leftStr = working.substring(0, splitIdx)
            val rightStr = working.substring(splitIdx + 2)
            val leftParts = if (leftStr.isEmpty()) emptyList() else leftStr.split(':')
            val rightParts = if (rightStr.isEmpty()) emptyList() else rightStr.split(':')
            val totalProvided = leftParts.size + rightParts.size
            if (totalProvided >= targetGroups) return null // "::" must compress at least one group

            var pos = 0
            for (part in leftParts) {
                val parsed = parseHexGroup(part) ?: return null
                groups[pos++] = parsed
            }
            val zeroGroups = targetGroups - totalProvided
            pos += zeroGroups
            for (part in rightParts) {
                val parsed = parseHexGroup(part) ?: return null
                groups[pos++] = parsed
            }
        } else {
            val parts = working.split(':')
            if (parts.size != targetGroups) return null
            for (i in 0 until targetGroups) {
                val parsed = parseHexGroup(parts[i]) ?: return null
                groups[i] = parsed
            }
        }

        if (embeddedIpv4 != null) {
            groups[6] = ((embeddedIpv4[0].toInt() and 0xFF) shl 8) or (embeddedIpv4[1].toInt() and 0xFF)
            groups[7] = ((embeddedIpv4[2].toInt() and 0xFF) shl 8) or (embeddedIpv4[3].toInt() and 0xFF)
        }

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((groups[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (groups[i] and 0xFF).toByte()
        }
        return out
    }

    private fun parseHexGroup(part: String): Int? {
        if (part.isEmpty() || part.length > 4) return null
        var value = 0
        for (ch in part) {
            val digit = when (ch) {
                in '0'..'9' -> ch - '0'
                in 'a'..'f' -> ch - 'a' + 10
                in 'A'..'F' -> ch - 'A' + 10
                else -> return null
            }
            value = (value shl 4) or digit
        }
        return value
    }

    private fun toAsciiDnsName(host: String): String {
        val ascii = if (host.all { it.code < 0x80 }) {
            host.lowercase(Locale.US)
        } else {
            IDN.toASCII(host).lowercase(Locale.US)
        }
        require(ascii.isNotEmpty()) { "DNS hostname must not be empty" }
        val withoutTrailingDot = if (ascii.endsWith('.')) ascii.dropLast(1) else ascii
        require(withoutTrailingDot.isNotEmpty() && withoutTrailingDot.length <= 253) {
            "Invalid DNS hostname length: '$host'"
        }
        val labels = withoutTrailingDot.split('.')
        for ((index, label) in labels.withIndex()) {
            require(label.isNotEmpty() && label.length <= 63) {
                "Invalid DNS label in hostname: '$host'"
            }
            if (label == "*") {
                require(index == 0 && labels.size >= 2) {
                    "Wildcard '*' is only valid as the leftmost DNS label: '$host'"
                }
                continue
            }
            require(!label.startsWith('-') && !label.endsWith('-')) {
                "DNS label must not start or end with '-': '$host'"
            }
            for (ch in label) {
                val validChar = (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-' || ch == '_'
                require(validChar) {
                    "Illegal character '$ch' in DNS hostname: '$host'"
                }
            }
        }
        require(!labels.last().all { it in '0'..'9' }) {
            "Invalid all-numeric top-level DNS label (or malformed IP literal): '$host'"
        }
        return ascii
    }

    private fun generatePositiveSerialNumber(): BigInteger {
        // Positive random 128-bit serial in [1, 2^127] (guaranteed positive, never zero)
        return BigInteger(127, secureRandom).add(BigInteger.ONE)
    }

    private fun buildDistinguishedName(commonName: String, organization: String): ByteArray {
        val rdns = ArrayList<ByteArray>(2)
        if (organization.isNotEmpty()) {
            rdns.add(
                Asn1Der.set(
                    Asn1Der.sequence(
                        Asn1Der.oid(OID_ORGANIZATION),
                        Asn1Der.utf8String(organization),
                    )
                )
            )
        }
        rdns.add(
            Asn1Der.set(
                Asn1Der.sequence(
                    Asn1Der.oid(OID_COMMON_NAME),
                    Asn1Der.utf8String(commonName),
                )
            )
        )
        return Asn1Der.sequence(rdns)
    }

    private fun buildExtension(oid: String, critical: Boolean, value: ByteArray): ByteArray {
        return if (critical) {
            Asn1Der.sequence(
                Asn1Der.oid(oid),
                Asn1Der.boolean(true),
                Asn1Der.octetString(value),
            )
        } else {
            // Per X.690 DER, DEFAULT FALSE MUST be omitted
            Asn1Der.sequence(
                Asn1Der.oid(oid),
                Asn1Der.octetString(value),
            )
        }
    }

    private fun buildSignedX509V3Certificate(
        serialNumber: BigInteger,
        issuerDer: ByteArray,
        subjectDer: ByteArray,
        notBefore: Instant,
        notAfter: Instant,
        subjectPublicKeyInfoDer: ByteArray,
        extensions: List<ByteArray>,
        signingPrivateKey: PrivateKey,
    ): ByteArray {
        val sigAlgId = Asn1Der.sequence(
            Asn1Der.oid(OID_SHA256_WITH_RSA),
            Asn1Der.nullValue(),
        )
        val versionField = Asn1Der.explicitTag(0, Asn1Der.integer(2)) // v3 == 2
        val validityField = Asn1Der.sequence(
            Asn1Der.time(notBefore),
            Asn1Der.time(notAfter),
        )
        val extensionsField = Asn1Der.explicitTag(3, Asn1Der.sequence(extensions))

        val tbsCertificate = Asn1Der.sequence(
            versionField,
            Asn1Der.integer(serialNumber),
            sigAlgId,
            issuerDer,
            validityField,
            subjectDer,
            subjectPublicKeyInfoDer,
            extensionsField,
        )

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(signingPrivateKey)
        signer.update(tbsCertificate)
        val signatureBytes = signer.sign()

        return Asn1Der.sequence(
            tbsCertificate,
            sigAlgId,
            Asn1Der.bitString(signatureBytes, unusedBits = 0),
        )
    }

    private fun extractCommonName(certificate: X509Certificate): String {
        val cnOidBytes = Asn1Der.oid(OID_COMMON_NAME)
        val encoded = certificate.subjectX500Principal.encoded
        runCatching {
            val nameSeq = Asn1Der.readElement(encoded, 0)
            if (nameSeq.tag != Asn1Der.TAG_SEQUENCE) return@runCatching
            var offset = nameSeq.contentOffset
            while (offset < nameSeq.nextOffset) {
                val rdnSet = Asn1Der.readElement(encoded, offset)
                offset = rdnSet.nextOffset
                var attrOffset = rdnSet.contentOffset
                while (attrOffset < rdnSet.nextOffset) {
                    val atvSeq = Asn1Der.readElement(encoded, attrOffset)
                    attrOffset = atvSeq.nextOffset
                    val oidEl = Asn1Der.readElement(encoded, atvSeq.contentOffset)
                    val fullOid = encoded.copyOfRange(atvSeq.contentOffset, oidEl.nextOffset)
                    if (fullOid.contentEquals(cnOidBytes)) {
                        val valEl = Asn1Der.readElement(encoded, oidEl.nextOffset)
                        return String(valEl.contentBytes(encoded), Charsets.UTF_8)
                    }
                }
            }
        }
        return certificate.subjectX500Principal.name
    }
}
