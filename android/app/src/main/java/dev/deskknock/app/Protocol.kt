package dev.deskknock.app

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Wire protocol shared with the Linux pam_deskknock module (version 1). */
object Protocol {
    const val VERSION = 1
    const val DEFAULT_PORT = 47653
    const val NONCE_LEN = 32
    const val MAX_PACKET = 1400
    const val MAX_TAPS = 16
    const val MIN_TAPS = 4
    const val MIN_WINDOW_MS = 500
    const val MAX_WINDOW_MS = 5_000
    const val DEFAULT_WINDOW_MS = 3500
    private const val SIGN_DOMAIN = "pam_deskknock/v1\n"
    private val B64_FLAGS = Base64.NO_WRAP

    data class Challenge(val nonce: ByteArray, val windowMs: Int)

    private fun canonicalBase64Decode(text: String, expectedBytes: Int): ByteArray? {
        if (text.isEmpty() || text.length % 4 != 0) return null
        if (!Regex("^[A-Za-z0-9+/]+={0,2}$").matches(text)) return null
        val decoded = try {
            Base64.decode(text, B64_FLAGS)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (decoded.size != expectedBytes) return null
        // Require canonical encoding (padding and zero trailing bits) so the
        // string we verify is exactly what the Linux side signed/encoded.
        if (Base64.encodeToString(decoded, B64_FLAGS) != text) return null
        return decoded
    }

    fun parseChallenge(packet: ByteArray): Challenge? {
        if (packet.isEmpty() || packet.size > MAX_PACKET) return null
        val obj = try {
            JSONObject(String(packet, Charsets.UTF_8))
        } catch (_: Exception) {
            return null
        }
        if (obj.optInt("v", -1) != VERSION) return null
        if (obj.optString("type", "") != "challenge") return null
        val nonceText = obj.optString("nonce", "")
        val nonce = canonicalBase64Decode(nonceText, NONCE_LEN) ?: return null
        val window = obj.optLong("window_ms", -1L)
        if (window < MIN_WINDOW_MS || window > MAX_WINDOW_MS) return null
        return Challenge(nonce, window.toInt())
    }

    /**
     * Canonical signed payload:
     *   "pam_deskknock/v1\n" || nonce[32] || uint8 tapCount || uint32_be deltas[n]
     */
    fun buildSignedPayload(nonce: ByteArray, deltasMs: IntArray): ByteArray {
        require(nonce.size == NONCE_LEN) { "nonce must be 32 bytes" }
        require(deltasMs.size in 1..MAX_TAPS) { "invalid tap count" }
        val domain = SIGN_DOMAIN.toByteArray(Charsets.US_ASCII)
        val buf = ByteBuffer.allocate(domain.size + NONCE_LEN + 1 + 4 * deltasMs.size)
            .order(ByteOrder.BIG_ENDIAN)
        buf.put(domain)
        buf.put(nonce)
        buf.put(deltasMs.size.toByte())
        for (delta in deltasMs) {
            require(delta >= 0) { "negative delta" }
            buf.putInt(delta)
        }
        return buf.array()
    }

    fun buildResponse(nonce: ByteArray, deltasMs: IntArray, signatureDer: ByteArray): ByteArray {
        val obj = JSONObject()
        obj.put("v", VERSION)
        obj.put("type", "response")
        obj.put("nonce", Base64.encodeToString(nonce, B64_FLAGS))
        val arr = JSONArray()
        for (d in deltasMs) arr.put(d)
        obj.put("deltas_ms", arr)
        obj.put("sig", Base64.encodeToString(signatureDer, B64_FLAGS))
        return obj.toString().toByteArray(Charsets.UTF_8)
    }

    fun buildError(nonce: ByteArray, code: String): ByteArray {
        val obj = JSONObject()
        obj.put("v", VERSION)
        obj.put("type", "error")
        obj.put("nonce", Base64.encodeToString(nonce, B64_FLAGS))
        obj.put("error", code)
        return obj.toString().toByteArray(Charsets.UTF_8)
    }
}
