package com.hiensoft.vaultivon

import android.content.Context
import android.util.AtomicFile
import java.io.File

class VaultStore(private val context:Context) {
    companion object { private val mutex=Any() }
    private val file=AtomicFile(File(context.noBackupFilesDir,"vault.vlt"))
    fun exists()=file.baseFile.exists() || File(file.baseFile.path+".bak").exists()
    fun read():ByteArray=synchronized(mutex){file.openRead().use { input -> val bytes=input.readNBytesCompat(VaultCrypto.MAX_FILE+1);require(bytes.size<=VaultCrypto.MAX_FILE);bytes }}
    fun write(blob:ByteArray)=synchronized(mutex){VaultCrypto.getSalt(blob);val stream=file.startWrite();try{stream.write(blob);file.finishWrite(stream)}catch(e:Exception){file.failWrite(stream);throw e};runCatching{ScheduledBackup.afterWrite(context)};Unit}
}
fun java.io.InputStream.readNBytesCompat(limit:Int):ByteArray { val out=java.io.ByteArrayOutputStream();val b=ByteArray(8192);while(out.size()<limit){val n=read(b,0,minOf(b.size,limit-out.size()));if(n<0)break;if(n==0)continue;out.write(b,0,n)};return out.toByteArray() }
