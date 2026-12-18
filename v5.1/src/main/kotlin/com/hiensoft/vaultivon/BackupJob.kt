package com.hiensoft.vaultivon
import android.app.job.*
import android.content.*
import android.net.Uri
import android.provider.DocumentsContract
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.security.MessageDigest

object ScheduledBackup {
    private const val PERIODIC=4171
    private const val CHANGE=4172
    private val mutex=Any()
    fun prefs(c:Context)=c.getSharedPreferences("scheduled_backup",Context.MODE_PRIVATE)
    fun digest(blob:ByteArray)=MessageDigest.getInstance("SHA-256").digest(blob).joinToString(""){"%02x".format(it.toInt() and 255)}
    fun record(c:Context,blob:ByteArray,location:String,label:String,external:Boolean)=synchronized(mutex){val p=prefs(c);val history=runCatching{JSONArray(p.getString("history","[]"))}.getOrElse{JSONArray()};val item=JSONObject().put("time",System.currentTimeMillis()).put("location",location).put("label",label);val next=JSONArray().put(item);for(i in 0 until minOf(history.length(),49))next.put(history.getJSONObject(i));val edit=p.edit().putLong("last",System.currentTimeMillis()).putString("digest",digest(blob)).putString("location",location).putString("history",next.toString()).putBoolean("failed",false);if(external)edit.putLong("externalLast",System.currentTimeMillis()).putString("externalDigest",digest(blob));check(edit.commit())}
    fun dirty(c:Context):Boolean=runCatching{digest(VaultStore(c).read())!=prefs(c).getString("externalDigest","")}.getOrDefault(true)
    fun afterWrite(c:Context){if(!PremiumAccess.allowed(c)||!BackupProtection.ready(c))return;val p=prefs(c);if(p.getString("mode","")!=""&&p.getInt("hours",24)==0)scheduleChange(c)}
    private fun scheduler(c:Context)=requireNotNull(c.getSystemService(JobScheduler::class.java))
    private fun builder(c:Context,id:Int)=JobInfo.Builder(id,ComponentName(c,BackupJob::class.java)).setPersisted(true).apply{if(prefs(c).getString("mode","")=="drive")setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)}
    private fun scheduleChange(c:Context){if(scheduler(c).getPendingJob(CHANGE)!=null)return;check(scheduler(c).schedule(builder(c,CHANGE).setMinimumLatency(5000L).setBackoffCriteria(30000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build())==JobScheduler.RESULT_SUCCESS)}
    private fun schedule(c:Context,hours:Int){require(hours in listOf(0,24,168));scheduler(c).cancel(PERIODIC);scheduler(c).cancel(CHANGE);if(hours==0)scheduleChange(c)else check(scheduler(c).schedule(builder(c,PERIODIC).setPeriodic(hours*3600000L).build())==JobScheduler.RESULT_SUCCESS)}
    fun enable(c:Context,uri:Uri,hours:Int){require(PremiumAccess.allowed(c)&&BackupProtection.ready(c));c.contentResolver.takePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION);check(prefs(c).edit().putString("mode","folder").putString("tree",uri.toString()).putInt("hours",hours).remove("autoDigest").commit());schedule(c,hours)}
    fun enableDrive(c:Context,account:DriveBackup.Account,hours:Int,digest:String){require(PremiumAccess.allowed(c)&&BackupProtection.ready(c));check(prefs(c).edit().putString("mode","drive").putString("accountId",account.id).putString("accountLabel",account.label).putInt("hours",hours).putString("autoDigest",digest).commit());schedule(c,hours)}
    fun disable(c:Context){scheduler(c).cancel(PERIODIC);scheduler(c).cancel(CHANGE);val p=prefs(c);p.getString("tree",null)?.let{runCatching{c.contentResolver.releasePersistableUriPermission(Uri.parse(it),Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)}};p.edit().remove("mode").remove("tree").remove("hours").remove("accountId").remove("accountLabel").remove("autoDigest").apply()}
    fun read(c:Context,uri:Uri)=requireNotNull(c.contentResolver.openInputStream(uri)).use{it.readNBytesCompat(DualBackup.MAX_FILE+1)}.also{DualBackup.validate(it)}
    fun writeVerified(c:Context,uri:Uri,blob:ByteArray){require(DualBackup.isDual(blob));DualBackup.validate(blob);requireNotNull(c.contentResolver.openOutputStream(uri,"wt")).use{it.write(blob)};check(read(c,uri).contentEquals(blob)){"Readback mismatch"}}
    fun run(c:Context){if(!PremiumAccess.allowed(c)||!BackupProtection.ready(c))return;val p=prefs(c);val mode=p.getString("mode","")?:"";if(mode.isEmpty())return;val local=VaultStore(c).read();val d=digest(local);if(d==p.getString("autoDigest",null)){p.edit().putBoolean("failed",false).apply();return};val blob=BackupProtection.seal(c,local);if(mode=="drive"){val token=DriveBackup.silentToken(c);try{val account=DriveBackup.account(token);check(account.id==p.getString("accountId",null));check(PremiumAccess.allowed(c)&&p.getString("mode","")=="drive");val v=DriveBackup.upload(token,blob);record(c,local,"Google Drive",v.name,true)}catch(e:Exception){DriveBackup.invalidateIfUnauthorized(c,token,e);throw e}}else{val tree=Uri.parse(p.getString("tree",null)?:error("Not configured"));val parent=DocumentsContract.buildDocumentUriUsingTree(tree,DocumentsContract.getTreeDocumentId(tree));val filename="Vaultivon-v4-${System.currentTimeMillis()}.vlt";val doc=DocumentsContract.createDocument(c.contentResolver,parent,"application/octet-stream",filename)?:error("Cannot create backup");try{writeVerified(c,doc,blob);record(c,local,"Selected folder",filename,false)}catch(e:Exception){runCatching{DocumentsContract.deleteDocument(c.contentResolver,doc)};throw e}};p.edit().putString("autoDigest",d).apply()}
    fun finishChange(c:Context){if(!PremiumAccess.allowed(c)||!BackupProtection.ready(c))return;val p=prefs(c);if(p.getInt("hours",24)==0&&p.getString("mode","")!=""&&runCatching{digest(VaultStore(c).read())!=p.getString("autoDigest",null)}.getOrDefault(false))scheduleChange(c)}
}
class BackupJob:JobService(){private val executor=Executors.newSingleThreadExecutor();private var future:Future<*>?=null;override fun onStartJob(p:JobParameters):Boolean{future=executor.submit{var failed=false;try{ScheduledBackup.run(this)}catch(_:Exception){failed=true;ScheduledBackup.prefs(this).edit().putBoolean("failed",true).apply()}finally{if(!Thread.currentThread().isInterrupted){jobFinished(p,failed);if(!failed&&p.jobId==4172)android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({runCatching{ScheduledBackup.finishChange(this)}},1000)}}};return true};override fun onStopJob(p:JobParameters):Boolean{future?.cancel(true);return true};override fun onDestroy(){executor.shutdownNow();super.onDestroy()}}
