package com.hiensoft.vaultivon

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/** Vaultivon v5 phrase syntax and salted, domain-separated derivation. Not BIP39. */
object RecoveryPhraseV5 {
    private const val MAX_INPUT = 4096
    private val format = Regex("[a-z]{1,64}( [a-z]{1,64}){23}")
    private val random = SecureRandom()
    enum class Issue { NONE, LENGTH, WORD_COUNT, CHARACTERS, MISMATCH, OBVIOUS_REPETITION }
    data class Check(val count: Int, val issue: Issue)

    fun normalize(input: String): String {
        require(input.length <= MAX_INPUT)
        // Explicit ASCII case folding; never strip accents or depend on device locale.
        val out = StringBuilder(input.length)
        var space = false
        for (c in input) {
            if (c.isWhitespace()) { if (out.isNotEmpty()) space = true; continue }
            if (space) { out.append(' '); space = false }
            out.append(if (c in 'A'..'Z') c.lowercaseChar() else c)
        }
        return out.toString()
    }

    fun check(input: String, custom: Boolean = false): Check {
        if (input.length > MAX_INPUT) return Check(0, Issue.LENGTH)
        val normalized = normalize(input)
        val words = if (normalized.isEmpty()) emptyList() else normalized.split(' ')
        if (words.any { it.length !in 1..64 || it.any { c -> c !in 'a'..'z' } }) return Check(words.size, Issue.CHARACTERS)
        if (words.size != 24) return Check(words.size, Issue.WORD_COUNT)
        // A deliberately limited rejection rule; this does not estimate entropy.
        if (custom && (words.toSet().size < 8 || (1..12).any { p -> (p until 24).all { i -> words[i] == words[i % p] } }))
            return Check(24, Issue.OBVIOUS_REPETITION)
        return Check(24, Issue.NONE)
    }
    fun confirm(first: String, second: String, custom: Boolean): Issue {
        val a = check(first, custom); if (a.issue != Issue.NONE) return a.issue
        val b = check(second, custom); if (b.issue != Issue.NONE) return b.issue
        val x = normalize(first).toByteArray(Charsets.US_ASCII)
        val y = normalize(second).toByteArray(Charsets.US_ASCII)
        return try { if (MessageDigest.isEqual(x, y)) Issue.NONE else Issue.MISMATCH }
        finally { x.fill(0); y.fill(0) }
    }

    private val randomWords = "acorn amber anchor apple arch arrow atlas autumn bamboo basil bay beach beacon bean bear berry birch bird bloom blue boat book brass breeze bridge brook brush cabin cactus candle canyon cedar cherry cloud clover coast coral cosmos crane creek crown crystal dawn deer delta desert dove drift dune eagle earth echo elm ember fern field finch fire fjord flame flora fog forest fox frost garden gem ginger glacier glow grape grass grove harbor hawk hazel hill honey iris ivory jade jasmine jazz juniper kite lake leaf lemon lily linen lotus lunar maple marble meadow mint mist moon moss mountain nectar night north oak ocean olive onyx opal orchid otter owl palm pebble pepper pine plum pond poppy quartz rain raven reef ridge river rose ruby sage sand sea shell shore silver sky snow solar sparrow spring spruce star stone storm stream sun swan teal thorn tide tiger trail tulip valley violet wave wheat willow wind winter wolf wood wren zephyr".split(' ').distinct()
    fun generate(): String = List(24) { randomWords[random.nextInt(randomWords.size)] }.joinToString(" ")
    fun legacyBytes(code: String): ByteArray {
        require(code.length <= MAX_INPUT)
        val hex = code.filterNot { it == '-' || it.isWhitespace() }
        require(hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })
        return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }


    /** Salt is the authenticated local or backup KDF salt, with distinct input domain from the password.
     * Do not apply enrollment heuristics during restore. Run on a worker thread. */
    fun customKey(phrase: String, recoverySalt: ByteArray): ByteArray {
        require(recoverySalt.size == 16)
        val normalized = normalize(phrase)
        require(format.matches(normalized)) { "Invalid recovery phrase format" }
        val input = ("Vaultivon/custom-recovery/v5\u0000" + normalized).toCharArray()
        val out = ByteArray(32)
        var success = false
        try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(MessageDigest.getInstance("SHA-256").digest("Vaultivon/recovery-salt/v5".toByteArray(Charsets.US_ASCII) + recoverySalt).copyOf(16)).withMemoryAsKB(65536).withIterations(3).withParallelism(1).build()
            val gen = Argon2BytesGenerator(); gen.init(params); gen.generateBytes(input, out)
            success = true
            return out
        } finally { input.fill('\u0000'); if (!success) out.fill(0) }
    }
}
