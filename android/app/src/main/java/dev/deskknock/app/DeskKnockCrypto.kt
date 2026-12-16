package dev.deskknock.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Locale

/**
 * Hardware-backed ECDSA P-256 key in Android Keystore (StrongBox where
 * available, otherwise TEE/software-backed Keystore).
 *
 * The key is deliberately not bound to user authentication so the phone can
 * answer challenges while the screen is locked, as required by the co-presence
 * design. Signing only happens inside this app's foreground listener service.
 */
object DeskKnockCrypto {
    private const val ALIAS = "deskknock_p256_v1"
    private const val PROVIDER = "AndroidKeyStore"

    data class PublicKeyInfo(
        val spkiBase64: String,
        val pem: String,
        val fingerprint: String,
        val spkiDer: ByteArray,
    )

    /** First 128 bits of SHA-256(SPKI DER), grouped as XXXX... 8 hex groups. */
    fun fingerprintOf(spki: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spki)
        return digest.copyOfRange(0, 16)
            .toList()
            .chunked(4)
            .joinToString(" ") { chunk ->
                chunk.joinToString("") { String.format(Locale.ROOT, "%02X", it.toInt() and 0xFF) }
            }
    }

    @Synchronized
    fun getOrCreateKey(): PublicKeyInfo {
        if (!loadKeyStore().containsAlias(ALIAS)) {
            try {
                generateKey(useStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            } catch (_: Exception) {
                try {
                    loadKeyStore().deleteEntry(ALIAS)
                } catch (_: Exception) {
                }
                generateKey(useStrongBox = false)
            }
        }
        return publicKeyInfo()
    }

    @Synchronized
    fun regenerateKey(): PublicKeyInfo {
        val ks = loadKeyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        return getOrCreateKey()
    }

    @Synchronized
    fun hasKey(): Boolean = try {
        loadKeyStore().containsAlias(ALIAS)
    } catch (_: Exception) {
        false
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun generateKey(useStrongBox: Boolean) {
        val generator =
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun publicKeyInfo(): PublicKeyInfo {
        val ks = loadKeyStore()
        val cert = ks.getCertificate(ALIAS)
            ?: throw IllegalStateException("Keystore key has no certificate")
        val spki = cert.publicKey.encoded
        val b64 = Base64.encodeToString(spki, Base64.NO_WRAP)
        val pem = buildString {
            append("-----BEGIN PUBLIC KEY-----\n")
            b64.chunked(64).forEach { append(it).append('\n') }
            append("-----END PUBLIC KEY-----\n")
        }
        return PublicKeyInfo(b64, pem, fingerprintOf(spki), spki)
    }

    @Synchronized
    fun sign(payload: ByteArray): ByteArray {
        val ks = loadKeyStore()
        val priv = ks.getKey(ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("Keystore key is missing")
        // Do not pass "AndroidKeyStore" as the provider: on Android the
        // Keystore key is used through the default JCA provider selected by
        // delayed provider selection, and not every build registers
        // "SHA256withECDSA" under the AndroidKeyStore provider name.
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv)
        sig.update(payload)
        return sig.sign()
    }
}
