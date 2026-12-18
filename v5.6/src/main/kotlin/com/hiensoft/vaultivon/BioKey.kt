package com.hiensoft.vaultivon
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.os.Build
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.security.KeyStore
import android.util.Base64

class BioKey(context:Context){
    private val prefs=context.getSharedPreferences("bio",Context.MODE_PRIVATE)
    private val alias="vaultivon_bio_v1"
    private fun ks()=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
    fun enabled()=prefs.contains("wrapped")&&prefs.contains("iv")
    fun clear(){prefs.edit().clear().commit();if(ks().containsAlias(alias))ks().deleteEntry(alias)}
    fun encryptCipher():Cipher {clear();val b=KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true).setRandomizedEncryptionRequired(true);if(Build.VERSION.SDK_INT>=30)b.setUserAuthenticationParameters(0,KeyProperties.AUTH_BIOMETRIC_STRONG) else b.setUserAuthenticationValidityDurationSeconds(-1);val g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");g.init(b.build());return Cipher.getInstance("AES/GCM/NoPadding").apply{init(Cipher.ENCRYPT_MODE,g.generateKey())}}
    fun save(cipher:Cipher,key:ByteArray,salt:ByteArray){cipher.updateAAD(salt);val w=cipher.doFinal(key);check(prefs.edit().putString("wrapped",Base64.encodeToString(w,Base64.NO_WRAP)).putString("iv",Base64.encodeToString(cipher.iv,Base64.NO_WRAP)).commit())}
    fun decryptCipher():Cipher {val iv=Base64.decode(prefs.getString("iv",null)?:error("No key"),Base64.NO_WRAP);return Cipher.getInstance("AES/GCM/NoPadding").apply{init(Cipher.DECRYPT_MODE,(ks().getKey(alias,null) as? SecretKey ?: throw java.security.UnrecoverableKeyException("Biometric key missing")),GCMParameterSpec(128,iv))}}
    fun unwrap(cipher:Cipher,salt:ByteArray):ByteArray {cipher.updateAAD(salt);return cipher.doFinal(Base64.decode(prefs.getString("wrapped",null)?:error("No key"),Base64.NO_WRAP))}
}
