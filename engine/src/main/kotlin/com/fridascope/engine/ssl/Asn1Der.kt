package com.fridascope.engine.ssl

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Pure-Kotlin strict ASN.1 DER encoder (ITU-T X.690) and minimal TLV reader
 * used for X.509 v3 certificate generation with zero external dependencies.
 */
object Asn1Der {
    const val TAG_BOOLEAN: Int = 0x01
    const val TAG_INTEGER: Int = 0x02
    const val TAG_BIT_STRING: Int = 0x03
    const val TAG_OCTET_STRING: Int = 0x04
    const val TAG_NULL: Int = 0x05
    const val TAG_OID: Int = 0x06
    const val TAG_UTF8_STRING: Int = 0x0C
    const val TAG_PRINTABLE_STRING: Int = 0x13
    const val TAG_IA5_STRING: Int = 0x16
    const val TAG_UTC_TIME: Int = 0x17
    const val TAG_GENERALIZED_TIME: Int = 0x18
    const val TAG_SEQUENCE: Int = 0x30
    const val TAG_SET: Int = 0x31

    private val UTC_TIME_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'", Locale.US).withZone(ZoneOffset.UTC)
    private val GENERALIZED_TIME_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'", Locale.US).withZone(ZoneOffset.UTC)

    data class DerElement(
        val tag: Int,
        val contentOffset: Int,
        val contentLength: Int,
        val nextOffset: Int,
    ) {
        fun contentBytes(source: ByteArray): ByteArray =
            source.copyOfRange(contentOffset, contentOffset + contentLength)
    }

    /**
     * Strictly encodes ASN.1 DER BOOLEAN per ITU-T X.690 §11.1:
     * TRUE MUST be 0xFF (never 0x01), FALSE MUST be 0x00.
     */
    fun boolean(value: Boolean): ByteArray =
        byteArrayOf(TAG_BOOLEAN.toByte(), 0x01, if (value) 0xFF.toByte() else 0x00)

    fun integer(value: BigInteger): ByteArray = tlv(TAG_INTEGER, value.toByteArray())

    fun integer(value: Long): ByteArray = integer(BigInteger.valueOf(value))

    fun integer(value: Int): ByteArray = integer(BigInteger.valueOf(value.toLong()))

    fun bitString(bytes: ByteArray, unusedBits: Int = 0): ByteArray {
        require(unusedBits in 0..7) { "unusedBits must be in 0..7, got $unusedBits" }
        require(bytes.isNotEmpty() || unusedBits == 0) {
            "Empty BIT STRING must have 0 unused bits, got $unusedBits"
        }
        val content = ByteArray(bytes.size + 1)
        content[0] = unusedBits.toByte()
        bytes.copyInto(content, destinationOffset = 1)
        return tlv(TAG_BIT_STRING, content)
    }

    fun octetString(bytes: ByteArray): ByteArray = tlv(TAG_OCTET_STRING, bytes)

    fun nullValue(): ByteArray = byteArrayOf(TAG_NULL.toByte(), 0x00)

    fun oid(dotted: String): ByteArray {
        val parts = dotted.trim().split('.')
        require(parts.size >= 2) { "OID must have at least two components: '$dotted'" }
        val arcs = parts.map { part ->
            require(part.isNotEmpty() && part.all { it in '0'..'9' }) {
                "Invalid OID component '$part' in '$dotted'"
            }
            BigInteger(part)
        }
        val first = arcs[0].toInt()
        require(arcs[0] >= BigInteger.ZERO && arcs[0] <= BigInteger.valueOf(2)) {
            "First OID arc must be 0, 1, or 2: '$dotted'"
        }
        if (first < 2) {
            require(arcs[1] < BigInteger.valueOf(40)) {
                "Second OID arc must be < 40 when first arc is $first: '$dotted'"
            }
        }
        val out = ByteArrayOutputStream()
        writeBase128(out, arcs[0].multiply(BigInteger.valueOf(40)).add(arcs[1]))
        for (i in 2 until arcs.size) {
            writeBase128(out, arcs[i])
        }
        return tlv(TAG_OID, out.toByteArray())
    }

    fun utf8String(value: String): ByteArray = tlv(TAG_UTF8_STRING, value.toByteArray(Charsets.UTF_8))

    fun printableString(value: String): ByteArray = tlv(TAG_PRINTABLE_STRING, value.toByteArray(Charsets.US_ASCII))

    fun ia5String(value: String): ByteArray = tlv(TAG_IA5_STRING, value.toByteArray(Charsets.US_ASCII))

    /**
     * Encodes an Instant as UTCTime (1950..2049) or GeneralizedTime (< 1950 or >= 2050)
     * in UTC per RFC 5280 §4.1.2.5.
     */
    fun time(instant: Instant): ByteArray {
        val utc = instant.atOffset(ZoneOffset.UTC)
        return if (utc.year in 1950..2049) {
            tlv(TAG_UTC_TIME, UTC_TIME_FORMATTER.format(instant).toByteArray(Charsets.US_ASCII))
        } else {
            tlv(TAG_GENERALIZED_TIME, GENERALIZED_TIME_FORMATTER.format(instant).toByteArray(Charsets.US_ASCII))
        }
    }

    fun sequence(vararg elements: ByteArray): ByteArray = tlv(TAG_SEQUENCE, concat(elements))

    fun sequence(elements: List<ByteArray>): ByteArray = tlv(TAG_SEQUENCE, concat(elements))

    fun set(vararg elements: ByteArray): ByteArray = set(elements.asList())

    fun set(elements: List<ByteArray>): ByteArray {
        val ordered = if (elements.size <= 1) {
            elements
        } else {
            elements.sortedWith(UNSIGNED_BYTE_ARRAY_COMPARATOR)
        }
        return tlv(TAG_SET, concat(ordered))
    }

    fun explicitTag(tagNumber: Int, content: ByteArray): ByteArray {
        require(tagNumber in 0..30) { "Context-specific tagNumber must be in 0..30, got $tagNumber" }
        return tlv(0xA0 or tagNumber, content)
    }

    fun implicitTag(tagNumber: Int, content: ByteArray, constructed: Boolean = false): ByteArray {
        require(tagNumber in 0..30) { "Context-specific tagNumber must be in 0..30, got $tagNumber" }
        val tagClass = if (constructed) 0xA0 else 0x80
        return tlv(tagClass or tagNumber, content)
    }

    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val lengthBytes = encodeLength(content.size)
        val out = ByteArray(1 + lengthBytes.size + content.size)
        out[0] = (tag and 0xFF).toByte()
        lengthBytes.copyInto(out, destinationOffset = 1)
        content.copyInto(out, destinationOffset = 1 + lengthBytes.size)
        return out
    }

    fun encodeLength(length: Int): ByteArray {
        require(length >= 0) { "DER length must be non-negative: $length" }
        if (length < 0x80) {
            return byteArrayOf(length.toByte())
        }
        return when {
            length <= 0xFF -> byteArrayOf(0x81.toByte(), length.toByte())
            length <= 0xFFFF -> byteArrayOf(
                0x82.toByte(),
                ((length ushr 8) and 0xFF).toByte(),
                (length and 0xFF).toByte(),
            )
            length <= 0xFFFFFF -> byteArrayOf(
                0x83.toByte(),
                ((length ushr 16) and 0xFF).toByte(),
                ((length ushr 8) and 0xFF).toByte(),
                (length and 0xFF).toByte(),
            )
            else -> byteArrayOf(
                0x84.toByte(),
                ((length ushr 24) and 0xFF).toByte(),
                ((length ushr 16) and 0xFF).toByte(),
                ((length ushr 8) and 0xFF).toByte(),
                (length and 0xFF).toByte(),
            )
        }
    }

    fun readElement(der: ByteArray, offset: Int = 0): DerElement {
        require(offset >= 0 && offset + 2 <= der.size) {
            "Truncated DER element at offset $offset (size=${der.size})"
        }
        val tag = der[offset].toInt() and 0xFF
        val firstLenByte = der[offset + 1].toInt() and 0xFF
        val contentOffset: Int
        val contentLength: Int
        if (firstLenByte < 0x80) {
            contentOffset = offset + 2
            contentLength = firstLenByte
        } else {
            val numLenBytes = firstLenByte and 0x7F
            require(numLenBytes in 1..4) {
                "Unsupported DER length octet count $numLenBytes at offset $offset"
            }
            require(offset + 2 + numLenBytes <= der.size) {
                "Truncated DER length at offset $offset"
            }
            var parsed = 0
            for (i in 0 until numLenBytes) {
                parsed = (parsed shl 8) or (der[offset + 2 + i].toInt() and 0xFF)
            }
            require(parsed >= 0) { "DER length overflow at offset $offset" }
            contentOffset = offset + 2 + numLenBytes
            contentLength = parsed
        }
        val nextOffset = contentOffset + contentLength
        require(nextOffset in contentOffset..der.size) {
            "DER element exceeds buffer bounds (end=$nextOffset, size=${der.size})"
        }
        return DerElement(
            tag = tag,
            contentOffset = contentOffset,
            contentLength = contentLength,
            nextOffset = nextOffset,
        )
    }

    private fun writeBase128(out: ByteArrayOutputStream, value: BigInteger) {
        if (value == BigInteger.ZERO) {
            out.write(0)
            return
        }
        val chunks = ArrayList<Int>(4)
        var current = value
        val mask = BigInteger.valueOf(0x7F)
        while (current > BigInteger.ZERO) {
            chunks.add(current.and(mask).toInt())
            current = current.shiftRight(7)
        }
        for (i in chunks.lastIndex downTo 0) {
            val b = if (i > 0) chunks[i] or 0x80 else chunks[i]
            out.write(b)
        }
    }

    private fun concat(elements: Array<out ByteArray>): ByteArray {
        var total = 0
        for (e in elements) total += e.size
        val out = ByteArray(total)
        var pos = 0
        for (e in elements) {
            e.copyInto(out, destinationOffset = pos)
            pos += e.size
        }
        return out
    }

    private fun concat(elements: List<ByteArray>): ByteArray {
        var total = 0
        for (e in elements) total += e.size
        val out = ByteArray(total)
        var pos = 0
        for (e in elements) {
            e.copyInto(out, destinationOffset = pos)
            pos += e.size
        }
        return out
    }

    private val UNSIGNED_BYTE_ARRAY_COMPARATOR = Comparator<ByteArray> { a, b ->
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return@Comparator diff
        }
        a.size - b.size
    }
}
