package com.hiensoft.vaultivon

import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/** VLT4 portable backup. RSA-OAEP wraps a fresh AES key; the RSA private key is
 * encrypted with a key requiring BOTH Argon2id(password) and the random security key.
 * The local backup configuration contains only a public key and encrypted private key.
 * Background backup needs neither plaintext credential nor a stored decryption key. */
object DualBackup {
    private val magic = "VLT4".toByteArray(Charsets.US_ASCII)
    private val domain = "Vaultivon/VLT4/private-key/v1".toByteArray(Charsets.US_ASCII)
    private const val CONFIG_MAX = 8192
    const val MAX_FILE = VaultCrypto.MAX_FILE + 16384
    private const val WRAPPED = 384 // RSA 3072
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
    fun isDual(blob:ByteArray) = blob.size >= 4 && blob.copyOfRange(0,4).contentEquals(magic)
    private fun int(n:Int) = ByteBuffer.allocate(4).putInt(n).array()
    private fun ByteBuffer.take(n:Int):ByteArray { require(n >= 0 && n <= remaining());return ByteArray(n).also{get(it)} }
    private fun ByteBuffer.field(max:Int):ByteArray { val n=int;require(n in 1..max);return take(n) }
    private fun sha(b:ByteArray)=MessageDigest.getInstance("SHA-256").digest(b)
    private fun binding(local:ByteArray):ByteArray = sha(VaultCrypto.getSalt(local)+(VaultCrypto.envelope(local)?:error("Security key not configured")))
    private fun aes(mode:Int,key:ByteArray,nonce:ByteArray,aad:ByteArray,data:ByteArray):ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run{init(mode,SecretKeySpec(key,"AES"),GCMParameterSpec(128,nonce));updateAAD(aad);doFinal(data)}
    private fun combined(password:String,code:String,salt:ByteArray):ByteArray {
        require(password.isNotEmpty()&&VaultCrypto.validRecovery(code));val chars=password.toCharArray();val clean=VaultCrypto.compactRecovery(code)
        val raw=ByteArray(32){clean.substring(it*2,it*2+2).toInt(16).toByte()};var p:ByteArray?=null
        try{val derived=VaultCrypto.derive(chars,salt);p=derived;return Mac.getInstance("HmacSHA256").run{init(SecretKeySpec(raw,"HmacSHA256"));update(domain);doFinal(derived)}}finally{chars.fill('\u0000');raw.fill(0);p?.fill(0)}
    }
    private data class Config(val salt:ByteArray,val binding:ByteArray,val public:ByteArray,val nonce:ByteArray,val encrypted:ByteArray){fun aad()=domain+salt+binding+public}
    private fun config(bytes:ByteArray):Config {require(bytes.size in 1..CONFIG_MAX);val b=ByteBuffer.wrap(bytes);val c=Config(b.take(16),b.take(32),b.field(1024),b.take(12),b.field(4096));require(b.remaining()==0&&c.encrypted.size>=17);return c}
    private data class Header(val configBytes:ByteArray,val wrapped:ByteArray,val nonce:ByteArray,val end:Int)
    private fun header(blob:ByteArray):Header{require(isDual(blob)&&blob.size<=MAX_FILE);val b=ByteBuffer.wrap(blob);b.position(4);val c=b.field(CONFIG_MAX);config(c);val wrapped=b.take(WRAPPED);val nonce=b.take(12);require(b.remaining()>=16);return Header(c,wrapped,nonce,b.position())}
    fun validate(blob:ByteArray){header(blob)}
    fun matches(configBytes:ByteArray,local:ByteArray)=runCatching{MessageDigest.isEqual(config(configBytes).binding,binding(local))}.getOrDefault(false)
    /** Validate both credentials against the local vault before enabling portable protection. */
    fun configure(local:ByteArray,password:String,code:String):ByteArray {
        val salt=VaultCrypto.getSalt(local);val chars=password.toCharArray();var key:ByteArray?=null;var plain:ByteArray?=null;var combo:ByteArray?=null;var priv:ByteArray?=null
        try{val k=VaultCrypto.derive(chars,salt);key=k;VaultCrypto.verifySecurityKey(local,k,code);val p=VaultCrypto.open(local,k);plain=p;VaultData.decode(p)
            val pair=KeyPairGenerator.getInstance("RSA").apply{initialize(3072)}.generateKeyPair();val pub=pair.public.encoded;val privateBytes=pair.private.encoded;priv=privateBytes;val bs=VaultCrypto.salt();val bind=binding(local);val nonce=VaultCrypto.randomBytes(12);val ck=combined(password,code,bs);combo=ck
            val enc=aes(Cipher.ENCRYPT_MODE,ck,nonce,domain+bs+bind+pub,privateBytes)
            return (bs+bind+int(pub.size)+pub+nonce+int(enc.size)+enc).also{config(it)}
        }finally{chars.fill('\u0000');key?.fill(0);plain?.fill(0);combo?.fill(0);priv?.fill(0)}
    }
    fun seal(local:ByteArray,configBytes:ByteArray):ByteArray {
        require(matches(configBytes,local)){"Backup protection must be configured for this vault"};val c=config(configBytes);val key=VaultCrypto.randomBytes(32)
        try{val pub=KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(c.public));val wrapped=Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run{init(Cipher.ENCRYPT_MODE,pub,oaep);doFinal(key)};require(wrapped.size==WRAPPED);val nonce=VaultCrypto.randomBytes(12);val aad=magic+int(configBytes.size)+configBytes+wrapped+nonce;return (aad+aes(Cipher.ENCRYPT_MODE,key,nonce,aad,local)).also{require(it.size<=MAX_FILE)}}finally{key.fill(0)}
    }
    fun open(blob:ByteArray,password:String,code:String):ByteArray {
        val h=header(blob);val c=config(h.configBytes);val combo=combined(password,code,c.salt);var raw:ByteArray?=null;var dataKey:ByteArray?=null;var local:ByteArray?=null;var success=false
        try{val privateBytes=aes(Cipher.DECRYPT_MODE,combo,c.nonce,c.aad(),c.encrypted);raw=privateBytes;val priv=KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(privateBytes));val k=Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run{init(Cipher.DECRYPT_MODE,priv,oaep);doFinal(h.wrapped)};dataKey=k;require(k.size==32)
            val inner=aes(Cipher.DECRYPT_MODE,k,h.nonce,blob.copyOfRange(0,h.end),blob.copyOfRange(h.end,blob.size));local=inner;require(matches(h.configBytes,inner));success=true;return inner
        }finally{combo.fill(0);raw?.fill(0);dataKey?.fill(0);if(!success)local?.fill(0)}
    }
    fun restoredConfig(blob:ByteArray,local:ByteArray):ByteArray = header(blob).configBytes.also{require(matches(it,local))}
}
