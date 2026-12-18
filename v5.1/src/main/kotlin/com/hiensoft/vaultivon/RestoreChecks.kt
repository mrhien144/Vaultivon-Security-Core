package com.hiensoft.vaultivon

/** Restore and verification always require both secrets. No local/legacy import fallback. */
object RestoreChecks {
    class FormatError(cause:Throwable):Exception(cause)
    class DataError(cause:Throwable):Exception(cause)
    fun count(blob:ByteArray,password:String,code:String):Int {
        try{DualBackup.validate(blob)}catch(e:Exception){throw FormatError(e)}
        val inner=DualBackup.open(blob,password,code)
        try{return countLocal(inner,password,code)}finally{inner.fill(0)}
    }
    fun countLocal(blob:ByteArray,password:String,code:String):Int {
        val key=VaultCrypto.recover(blob,password,code)
        try{val plain=VaultCrypto.open(blob,key);try{return VaultData.decode(plain).size}catch(e:Exception){throw DataError(e)}finally{plain.fill(0)}}finally{key.fill(0)}
    }
}
