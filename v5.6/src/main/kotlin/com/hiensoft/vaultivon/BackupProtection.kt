package com.hiensoft.vaultivon

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.security.MessageDigest

/** Only public encryption material and an encrypted private key are persisted. */
object BackupProtection {
    private val mutex=Any()
    private fun file(c:Context)=AtomicFile(File(c.noBackupFilesDir,"backup-protection-v4"))
    private fun digest(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun read(c:Context):ByteArray {val bytes=file(c).openRead().use{it.readNBytesCompat(8225)};require(bytes.size in 33..8224);val config=bytes.copyOfRange(0,bytes.size-32);require(MessageDigest.isEqual(digest(config),bytes.copyOfRange(bytes.size-32,bytes.size)));return config}
    fun ready(c:Context,local:ByteArray)=synchronized(mutex){runCatching{DualBackup.matches(read(c),local)}.getOrDefault(false)}
    fun ready(c:Context)=runCatching{ready(c,VaultStore(c).read())}.getOrDefault(false)
    fun install(c:Context,local:ByteArray,config:ByteArray)=synchronized(mutex){require(DualBackup.matches(config,local));val f=file(c);val s=f.startWrite();try{s.write(config);s.write(digest(config));f.finishWrite(s)}catch(e:Exception){f.failWrite(s);throw e}}
    fun configure(c:Context,local:ByteArray,password:String,code:String){val config=DualBackup.configure(local,password,code);install(c,local,config)}
    fun seal(c:Context,local:ByteArray)=synchronized(mutex){DualBackup.seal(local,read(c))}
}
