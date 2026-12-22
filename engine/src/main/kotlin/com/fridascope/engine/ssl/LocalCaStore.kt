package com.fridascope.engine.ssl

import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * Thread-safe, atomic disk persistence for the managed local CA certificate and private key.
 *
 * Layout under [baseDir]:
 * - `ca-cert.der`: public X.509 certificate in DER format
 * - `ca-cert.pem`: public X.509 certificate in PEM format
 * - `ca-key.pkcs8`: PKCS#8 private key DER with owner-only permissions
 */
class LocalCaStore(
    val baseDir: File,
) {
    private val lock = Any()

    val certDerFile: File = File(baseDir, CERT_DER_FILENAME)
    val certPemFile: File = File(baseDir, CERT_PEM_FILENAME)
    val privateKeyPkcs8File: File = File(baseDir, PRIVATE_KEY_PKCS8_FILENAME)

    fun load(): LocalCaMaterial? = synchronized(lock) {
        loadLocked()
    }

    fun inspect(): CaCertificateInfo? = synchronized(lock) {
        val ca = loadLocked() ?: return null
        LocalCaGenerator.inspectCertificate(
            certificate = ca.certificate,
            certificateDer = ca.certificateDer,
            certificatePem = ca.certificatePem,
        )
    }

    fun createIfMissing(commonName: String = LocalCaGenerator.DEFAULT_COMMON_NAME): LocalCaMaterial =
        synchronized(lock) {
            loadLocked() ?: createOrReplaceLocked(commonName)
        }

    fun createOrReplace(commonName: String = LocalCaGenerator.DEFAULT_COMMON_NAME): LocalCaMaterial =
        synchronized(lock) {
            createOrReplaceLocked(commonName)
        }

    fun replace(commonName: String = LocalCaGenerator.DEFAULT_COMMON_NAME): LocalCaMaterial =
        synchronized(lock) {
            createOrReplaceLocked(commonName)
        }

    fun remove(): Boolean = synchronized(lock) {
        var removedAny = false
        for (file in listOf(certDerFile, certPemFile, privateKeyPkcs8File)) {
            if (file.exists() && file.delete()) {
                removedAny = true
            }
        }
        baseDir.listFiles()
            ?.filter { it.isFile && it.name.startsWith("ca-") && it.name.endsWith(".tmp") }
            ?.forEach { it.delete() }
        removedAny
    }

    /**
     * Exports ONLY the public X.509 DER certificate bytes (never the private key).
     */
    fun exportDer(): ByteArray = synchronized(lock) {
        val ca = loadLocked()
            ?: throw IllegalStateException("No local CA certificate exists in ${baseDir.absolutePath}")
        ca.certificateDer.copyOf()
    }

    /**
     * Exports ONLY the public X.509 PEM certificate text (never the private key).
     */
    fun exportPem(): String = synchronized(lock) {
        val ca = loadLocked()
            ?: throw IllegalStateException("No local CA certificate exists in ${baseDir.absolutePath}")
        ca.certificatePem
    }

    /**
     * Atomically writes ONLY the public X.509 DER certificate to [targetFile].
     */
    fun exportDerTo(targetFile: File): Boolean = synchronized(lock) {
        val ca = loadLocked() ?: return false
        writeAtomic(targetFile, ca.certificateDer, ownerOnly = false)
        true
    }

    /**
     * Atomically writes ONLY the public X.509 PEM certificate to [targetFile].
     */
    fun exportPemTo(targetFile: File): Boolean = synchronized(lock) {
        val ca = loadLocked() ?: return false
        writeAtomic(targetFile, ca.certificatePem.toByteArray(Charsets.UTF_8), ownerOnly = false)
        true
    }

    private fun createOrReplaceLocked(commonName: String): LocalCaMaterial {
        Files.createDirectories(baseDir.toPath())
        val material = LocalCaGenerator.generateCa(commonName = commonName)
        writeAtomic(privateKeyPkcs8File, material.privateKeyPkcs8, ownerOnly = true)
        writeAtomic(certDerFile, material.certificateDer, ownerOnly = false)
        writeAtomic(certPemFile, material.certificatePem.toByteArray(Charsets.UTF_8), ownerOnly = false)
        return material
    }

    private fun loadLocked(): LocalCaMaterial? {
        if (!certDerFile.isFile || !privateKeyPkcs8File.isFile || !certPemFile.isFile) {
            return null
        }
        return runCatching {
            val certDer = certDerFile.readBytes()
            val keyPkcs8 = privateKeyPkcs8File.readBytes()
            val pemBytes = certPemFile.readBytes()
            val certPem = String(pemBytes, Charsets.UTF_8)

            val certificate = LocalCaGenerator.parseX509Certificate(certDer)
            val decodedPemDer = decodePemCertificate(certPem)
            if (!decodedPemDer.contentEquals(certDer)) {
                return null
            }

            val privateKey = KeyFactory.getInstance(certificate.publicKey.algorithm)
                .generatePrivate(PKCS8EncodedKeySpec(keyPkcs8))

            if (!keyPairMatches(certificate.publicKey, privateKey)) {
                return null
            }

            LocalCaMaterial(
                certificate = certificate,
                privateKey = privateKey,
                certificateDer = certDer,
                certificatePem = certPem,
                privateKeyPkcs8 = keyPkcs8,
                derSha256Hex = LocalCaGenerator.computeSha256Hex(certDer),
                pemSha256Hex = LocalCaGenerator.computeSha256Hex(pemBytes),
            )
        }.getOrNull()
    }

    private fun decodePemCertificate(pem: String): ByteArray {
        val beginMarker = "-----BEGIN CERTIFICATE-----"
        val endMarker = "-----END CERTIFICATE-----"
        val start = pem.indexOf(beginMarker)
        val end = pem.indexOf(endMarker)
        require(start >= 0 && end > start) { "Invalid PEM certificate format" }
        val base64Body = pem.substring(start + beginMarker.length, end)
            .replace("\r", "")
            .replace("\n", "")
            .trim()
        return Base64.getDecoder().decode(base64Body)
    }

    private fun keyPairMatches(publicKey: PublicKey, privateKey: PrivateKey): Boolean {
        if (publicKey is RSAPublicKey && privateKey is RSAPrivateCrtKey) {
            if (publicKey.modulus != privateKey.modulus ||
                publicKey.publicExponent != privateKey.publicExponent
            ) {
                return false
            }
        }
        val challenge = "fridascope-ca-key-check".toByteArray(Charsets.UTF_8)
        val sigAlg = when (publicKey.algorithm.uppercase()) {
            "RSA" -> "SHA256withRSA"
            "EC" -> "SHA256withECDSA"
            else -> return false
        }
        val signer = Signature.getInstance(sigAlg)
        signer.initSign(privateKey)
        signer.update(challenge)
        val sig = signer.sign()

        val verifier = Signature.getInstance(sigAlg)
        verifier.initVerify(publicKey)
        verifier.update(challenge)
        return verifier.verify(sig)
    }

    private fun writeAtomic(target: File, data: ByteArray, ownerOnly: Boolean) {
        val parent = target.parentFile
        if (parent != null) {
            Files.createDirectories(parent.toPath())
        }
        val tmp = File(parent ?: baseDir, "${target.name}.${System.nanoTime()}.tmp")
        try {
            if (ownerOnly) {
                createEmptyOwnerOnlyFile(tmp)
            }
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            if (ownerOnly) {
                restrictToOwnerOnly(tmp)
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
            if (ownerOnly) {
                restrictToOwnerOnly(target)
            }
        } catch (err: Throwable) {
            runCatching { Files.deleteIfExists(tmp.toPath()) }
            throw err
        }
    }

    private fun createEmptyOwnerOnlyFile(file: File) {
        val path = file.toPath()
        val createdWithPosix = runCatching {
            val attr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            Files.createFile(path, attr)
            true
        }.getOrDefault(false)
        if (!createdWithPosix) {
            if (!file.exists()) {
                Files.createFile(path)
            }
            restrictToOwnerOnly(file)
        }
    }

    private fun restrictToOwnerOnly(file: File) {
        val path = file.toPath()
        val appliedPosix = runCatching {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            true
        }.getOrDefault(false)

        if (!appliedPosix) {
            // Portable fallback + best-effort Windows NTFS owner-only ACL
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setExecutable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)

            runCatching {
                val aclView = Files.getFileAttributeView(path, AclFileAttributeView::class.java)
                if (aclView != null) {
                    val owner = aclView.owner
                    val ownerEntry = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(
                            AclEntryPermission.READ_DATA,
                            AclEntryPermission.WRITE_DATA,
                            AclEntryPermission.APPEND_DATA,
                            AclEntryPermission.READ_NAMED_ATTRS,
                            AclEntryPermission.WRITE_NAMED_ATTRS,
                            AclEntryPermission.READ_ATTRIBUTES,
                            AclEntryPermission.WRITE_ATTRIBUTES,
                            AclEntryPermission.DELETE,
                            AclEntryPermission.READ_ACL,
                            AclEntryPermission.WRITE_ACL,
                            AclEntryPermission.WRITE_OWNER,
                            AclEntryPermission.SYNCHRONIZE,
                        )
                        .build()
                    aclView.acl = listOf(ownerEntry)
                }
            }
        }
    }

    companion object {
        const val CERT_DER_FILENAME: String = "ca-cert.der"
        const val CERT_PEM_FILENAME: String = "ca-cert.pem"
        const val PRIVATE_KEY_PKCS8_FILENAME: String = "ca-key.pkcs8"
    }
}
