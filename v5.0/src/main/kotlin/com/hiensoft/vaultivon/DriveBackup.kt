package com.hiensoft.vaultivon

import android.content.Context
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.ClearTokenRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.Scope
import com.google.android.gms.tasks.Tasks
import org.json.JSONObject
import org.json.JSONArray
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import java.util.concurrent.TimeUnit

/** Only encrypted bytes leave the device. No token persistence or developer server. */
object DriveBackup {
    class HttpFailure(val status:Int,val reason:String=""):java.io.IOException("Drive HTTP $status")
    class MissingScope:java.io.IOException("Drive app-data permission missing")
    const val SCOPE="https://www.googleapis.com/auth/drive.appdata"
    fun request()=AuthorizationRequest.builder().setRequestedScopes(listOf(Scope(SCOPE))).build()
    fun token(r:AuthorizationResult):String {if(!r.grantedScopes.contains(SCOPE))throw MissingScope();return requireNotNull(r.accessToken).also{require(it.isNotBlank())}}
    fun silentToken(c:Context):String { val r=Tasks.await(Identity.getAuthorizationClient(c).authorize(request()),45,TimeUnit.SECONDS);check(!r.hasResolution());return token(r) }
    fun invalidateIfUnauthorized(c:Context,t:String,e:Throwable){if(e is HttpFailure&&e.status==401)runCatching{Tasks.await(Identity.getAuthorizationClient(c).clearToken(ClearTokenRequest.builder().setToken(t).build()),15,TimeUnit.SECONDS)}}
    private fun reason(conn:HttpsURLConnection):String=runCatching{val bytes=conn.errorStream?.use{it.readNBytesCompat(16384)}?:return@runCatching "";val err=JSONObject(String(bytes,Charsets.UTF_8)).optJSONObject("error");val raw=err?.optJSONArray("errors")?.optJSONObject(0)?.optString("reason").orEmpty();raw.takeIf{it.matches(Regex("[A-Za-z0-9_]{1,80}"))}.orEmpty()}.getOrDefault("")
    private fun esc(s:String)=URLEncoder.encode(s,"UTF-8")
    private fun request(token:String,path:String,method:String="GET",type:String?=null,parts:List<ByteArray> = emptyList(),max:Int=1024*1024):ByteArray {
        val conn=URL("https://www.googleapis.com$path").openConnection() as HttpsURLConnection
        try {conn.requestMethod=method;conn.instanceFollowRedirects=false;conn.connectTimeout=20000;conn.readTimeout=45000;conn.setRequestProperty("Authorization","Bearer $token")
            if(type!=null){conn.doOutput=true;conn.setRequestProperty("Content-Type",type);conn.setFixedLengthStreamingMode(parts.sumOf{it.size});conn.outputStream.use{out->parts.forEach{out.write(it)}}}
            val status=conn.responseCode;if(status !in 200..299)throw HttpFailure(status,reason(conn));return conn.inputStream.use{it.readNBytesCompat(max+1)}.also{require(it.size<=max)}
        }finally{conn.disconnect()}
    }
    data class Account(val id:String,val label:String)
    data class Version(val id:String,val name:String,val date:String,val size:Long=0)
    fun account(token:String):Account {val u=JSONObject(String(request(token,"/drive/v3/about?fields=user(permissionId,emailAddress)"),Charsets.UTF_8)).getJSONObject("user");return Account(u.getString("permissionId"),u.optString("emailAddress","Google Drive"))}
    fun versions(token:String):List<Version>{val out=mutableListOf<Version>();var page="";do{val previousPage=page;val path="/drive/v3/files?spaces=appDataFolder&pageSize=100&fields=nextPageToken,files(id,name,createdTime,size)&q="+esc("name contains 'Vaultivon-v4-'")+if(page.isEmpty())"" else "&pageToken="+esc(page);val j=JSONObject(String(request(token,path),Charsets.UTF_8));val arr=j.optJSONArray("files")?:JSONArray();for(i in 0 until arr.length()){val f=arr.getJSONObject(i);out.add(Version(f.getString("id"),f.getString("name"),f.optString("createdTime"),f.optLong("size",0)))};page=j.optString("nextPageToken","");check(out.size<=10000);check(page.isEmpty()||page!=previousPage){"Repeated page token"}}while(page.isNotEmpty());return out.sortedByDescending{it.date}}
    fun download(token:String,id:String):ByteArray=request(token,"/drive/v3/files/${esc(id)}?alt=media",max=DualBackup.MAX_FILE).also{DualBackup.validate(it)}
    fun upload(token:String,blob:ByteArray):Version {require(DualBackup.isDual(blob));DualBackup.validate(blob);val name="Vaultivon-v4-${System.currentTimeMillis()}-${java.util.UUID.randomUUID()}.vlt";val boundary="vaultivon_${java.util.UUID.randomUUID()}";val meta=JSONObject().put("name",name).put("parents",JSONArray().put("appDataFolder")).put("mimeType","application/octet-stream");val before="--$boundary\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n$meta\r\n--$boundary\r\nContent-Type: application/octet-stream\r\n\r\n".toByteArray();val after="\r\n--$boundary--\r\n".toByteArray();val r=JSONObject(String(request(token,"/upload/drive/v3/files?uploadType=multipart&fields=id,name,createdTime","POST","multipart/related; boundary=$boundary",listOf(before,blob,after)),Charsets.UTF_8));val v=Version(r.getString("id"),name,r.optString("createdTime"));check(download(token,v.id).contentEquals(blob)){"Readback mismatch"};return v}
}
