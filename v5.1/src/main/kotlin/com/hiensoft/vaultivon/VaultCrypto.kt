package com.hiensoft.vaultivon

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.*
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.nio.ByteBuffer

/** Version 1 has fixed KDF parameters; never accept KDF costs from untrusted input. */
object VaultCrypto {
    private val random = SecureRandom()
    private val magic = "VLL0".toByteArray(Charsets.US_ASCII)
    const val MAX_FILE = 16 * 1024 * 1024
    const val HEADER = 32 // magic + salt + nonce
    fun randomBytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    fun salt() = randomBytes(16)
    fun derive(password: CharArray, salt: ByteArray): ByteArray {
        require(salt.size == 16)
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13).withSalt(salt)
            .withMemoryAsKB(65536).withIterations(3).withParallelism(1).build()
        val gen = Argon2BytesGenerator(); gen.init(params)
        return ByteArray(32).also { gen.generateBytes(password, it) }
    }
    private val magic2 = "VLL4".toByteArray(Charsets.US_ASCII)
    const val RECOVERY_HEADER = 64 // magic, salt, 32-byte non-reversible verifier, nonce
    fun hasRecovery(blob:ByteArray):Boolean = blob.size>=4 && blob.copyOfRange(0,4).contentEquals(magic2)
    fun isLegacyLocal(blob:ByteArray):Boolean = blob.size>=4 && String(blob,0,4,Charsets.US_ASCII) in listOf("VLT1","VLT2")
    private fun legacyHeader(blob:ByteArray):Int { require(isLegacyLocal(blob)); val n=if(blob[3]==0x32.toByte())92 else 32; require(blob.size in (n+16)..MAX_FILE); return n }
    // Only for ordinary password unlock of the already-installed local vault. Never for imported files.
    fun localSaltForUnlock(blob:ByteArray):ByteArray { if(!isLegacyLocal(blob))return getSalt(blob);legacyHeader(blob);return blob.copyOfRange(4,20) }
    fun openLocalForUpgrade(blob:ByteArray,key:ByteArray):ByteArray {val n=legacyHeader(blob);return cipher(Cipher.DECRYPT_MODE,key,blob.copyOfRange(n-12,n),blob.copyOfRange(0,n)).doFinal(blob,n,blob.size-n)}
    fun getSalt(blob: ByteArray): ByteArray {
        require(blob.size in (HEADER+16)..MAX_FILE)
        require(if(hasRecovery(blob)) blob.size>=RECOVERY_HEADER+16 else blob.copyOfRange(0,4).contentEquals(magic)) { "Invalid vault" }
        return blob.copyOfRange(4,20)
    }
    fun envelope(blob:ByteArray):ByteArray? { getSalt(blob); return if(hasRecovery(blob))blob.copyOfRange(20,52) else null }
    private fun cipher(mode:Int,key:ByteArray,nonce:ByteArray,aad:ByteArray):Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        require(key.size==32);init(mode,SecretKeySpec(key,"AES"),GCMParameterSpec(128,nonce));updateAAD(aad)
    }
    fun newRecoveryKey():String { val raw=randomBytes(32);return try{raw.joinToString(""){"%02X".format(it.toInt() and 255)}.chunked(8).joinToString("-")}finally{raw.fill(0)} }
    fun compactRecovery(code:String):String=code.filterNot{it=='-'||it.isWhitespace()}
    fun validLegacyRecovery(code:String):Boolean=code.length<=4096&&compactRecovery(code).let{it.length==64&&it.all{c->c in '0'..'9'||c in 'a'..'f'||c in 'A'..'F'}}
    fun validRecovery(code:String):Boolean=validLegacyRecovery(code)||RecoveryPhraseV5.check(code).issue==RecoveryPhraseV5.Issue.NONE
    internal fun recoveryBytes(code:String,salt:ByteArray):ByteArray {
        // Preserve all legacy hexadecimal spellings; enrollment rejects this ambiguous phrase syntax.
        if(validLegacyRecovery(code)) return RecoveryPhraseV5.legacyBytes(code)
        return RecoveryPhraseV5.customKey(code,salt)
    }
    // A verifier, not a key envelope. Knowing the security key cannot reveal the local AES key.
    fun securityTag(code:String,key:ByteArray,salt:ByteArray):ByteArray {val raw=recoveryBytes(code,salt);return try{require(salt.size==16&&key.size==32);Mac.getInstance("HmacSHA256").run{init(SecretKeySpec(key,"HmacSHA256"));update("Vaultivon/local-security-verifier/v4".toByteArray(Charsets.US_ASCII));update(salt);doFinal(raw)}}finally{raw.fill(0)}}
    fun verifySecurityKey(blob:ByteArray,key:ByteArray,code:String){val tag=envelope(blob)?:error("No security key");val expected=securityTag(code,key,getSalt(blob));try{require(java.security.MessageDigest.isEqual(tag,expected))}finally{expected.fill(0)}}
    fun recover(blob:ByteArray,password:String,code:String):ByteArray {require(password.isNotEmpty()&&validRecovery(code));val chars=password.toCharArray();val k=try{derive(chars,getSalt(blob))}finally{chars.fill('\u0000')};try{verifySecurityKey(blob,k,code);val p=open(blob,k);p.fill(0);return k}catch(e:Exception){k.fill(0);throw e}}
    fun seal(plain: ByteArray, key: ByteArray, salt: ByteArray, recovery:ByteArray?=null): ByteArray {
        val size=if(recovery==null)HEADER else RECOVERY_HEADER
        require(key.size == 32 && salt.size == 16 && plain.size <= MAX_FILE-size-16)
        require(recovery==null||recovery.size==32)
        val nonce=randomBytes(12);val header=(if(recovery==null)magic else magic2)+salt+(recovery?:byteArrayOf())+nonce
        return header+cipher(Cipher.ENCRYPT_MODE,key,nonce,header).doFinal(plain)
    }
    fun open(blob: ByteArray, key: ByteArray): ByteArray {
        getSalt(blob);val size=if(hasRecovery(blob))RECOVERY_HEADER else HEADER
        return cipher(Cipher.DECRYPT_MODE,key,blob.copyOfRange(size-12,size),blob.copyOfRange(0,size)).doFinal(blob,size,blob.size-size)
    }
    fun generate(length: Int, upper: Boolean, lower: Boolean, digit: Boolean, symbol: Boolean): String {
        require(length in 8..128)
        val groups = listOf("ABCDEFGHIJKLMNOPQRSTUVWXYZ" to upper,"abcdefghijklmnopqrstuvwxyz" to lower,"0123456789" to digit,"!@#\$%^&*_-+=?" to symbol).filter { it.second }.map { it.first }
        require(groups.isNotEmpty()); val all=groups.joinToString("")
        // Rejection sampling gives uniform output conditional on every selected group being represented.
        while (true) {
            val s=CharArray(length) { all[random.nextInt(all.length)] }
            if (groups.all { g -> s.any { it in g } }) return String(s).also { s.fill('\u0000') }
            s.fill('\u0000')
        }
    }
    // Independent uniformly selected words; not a standard Diceware list.
    private val words="acorn amber anchor apple arch arrow atlas autumn bamboo basil bay beach beacon bean bear berry birch bird bloom blue boat book brass breeze bridge brook brush cabin cactus candle canyon cedar cherry cloud clover coast coral cosmos crane creek crown crystal dawn deer delta desert dove drift dune eagle earth echo elm ember fern field finch fire fjord flame flora fog forest fox frost garden gem ginger glacier glow grape grass grove harbor hawk hazel hill honey iris ivory jade jasmine jazz juniper kite lake leaf lemon lily linen lotus lunar maple marble meadow mint mist moon moss mountain nectar night north oak ocean olive onyx opal orchid otter owl palm pebble pepper pine plum pond poppy quartz rain raven reef ridge river rose ruby sage sand sea shell shore silver sky snow solar sparrow spring spruce star stone storm stream sun swan teal thorn tide tiger trail tulip valley violet wave wheat willow wind winter wolf wood wren zephyr".split(' ').distinct()
    fun passphrase(count:Int):String{require(count in 8..14);return List(count){words[random.nextInt(words.size)]}.joinToString("-")}
    fun base32(input:String):ByteArray {
        val s=input.uppercase(java.util.Locale.ROOT).filterNot { it.isWhitespace() || it=='=' }
        require(s.length in 16..256); var acc=0; var bits=0; val out=ByteArrayOutputStream()
        for(c in s){ val v="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); require(v>=0); acc=(acc shl 5) or v; bits+=5; if(bits>=8){bits-=8;out.write((acc shr bits) and 255);acc=acc and ((1 shl bits)-1)} }
        require(acc==0); return out.toByteArray()
    }
    fun totp(secret:String, unixSeconds:Long, digits:Int=6, algorithm:String="SHA1", period:Int=30):String {
        require(digits in listOf(6,8) && algorithm in listOf("SHA1","SHA256","SHA512") && period in 15..120); val bytes=base32(secret)
        try { val mac=Mac.getInstance("Hmac$algorithm"); mac.init(SecretKeySpec(bytes,"Hmac$algorithm")); val h=mac.doFinal(ByteBuffer.allocate(8).putLong(unixSeconds/period).array()); val o=h.last().toInt() and 15
            val bin=ByteBuffer.wrap(h,o,4).int and 0x7fffffff; val mod=if(digits==6) 1000000 else 100000000
            return (bin%mod).toString().padStart(digits,'0')
        } finally { bytes.fill(0) }
    }
}
