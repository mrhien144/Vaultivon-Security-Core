package com.hiensoft.vaultivon
import java.io.*
import java.util.UUID

enum class Kind { LOGIN, NOTE, CARD, IDENTITY, OTP, FILE }
data class Entry(val id:String=UUID.randomUUID().toString(),val kind:Kind=Kind.LOGIN,val title:String="",val user:String="",val secret:String="",val website:String="",val notes:String="",val category:String="",val favorite:Boolean=false,val modified:Long=System.currentTimeMillis(),val vault:String="Personal",val fields:List<Pair<String,String>> = emptyList(),val history:List<Pair<Long,String>> = emptyList(),val passwordChanged:Long=modified,val attachment:String="",val mime:String="",val appBinding:String="",val otpAlgorithm:String="SHA1",val otpDigits:Int=6,val otpPeriod:Int=30)
object VaultData {
    private const val MAX_TEXT=128*1024
    const val MAX_ATTACHMENT=2*1024*1024
    private const val MAX_B64=2800000
    private class LimitedBuffer:ByteArrayOutputStream(){override fun write(b:Int){require(count<VaultCrypto.MAX_FILE-VaultCrypto.RECOVERY_HEADER-16);super.write(b)};override fun write(b:ByteArray,off:Int,len:Int){require(len>=0&&count.toLong()+len<=VaultCrypto.MAX_FILE-VaultCrypto.RECOVERY_HEADER-16);super.write(b,off,len)}}
    private fun DataOutputStream.put(s:String,limit:Int=MAX_TEXT){val b=s.toByteArray(Charsets.UTF_8);require(b.size<=limit);writeInt(b.size);write(b)}
    private fun DataInputStream.get(limit:Int=MAX_TEXT):String{val n=readInt();require(n in 0..limit&&n<=available());return String(ByteArray(n).also{readFully(it)},Charsets.UTF_8)}
    fun encode(entries:List<Entry>):ByteArray {require(entries.size<=10000);val b=LimitedBuffer();DataOutputStream(b).use{d->d.writeInt(2);d.writeInt(entries.size);entries.forEach{e->d.put(e.id);d.put(e.kind.name);d.put(e.title);d.put(e.user);d.put(e.secret);d.put(e.website);d.put(e.notes);d.put(e.category);d.writeBoolean(e.favorite);d.writeLong(e.modified);d.put(e.vault);require(e.fields.size<=50&&e.history.size<=20);d.writeInt(e.fields.size);e.fields.forEach{(k,v)->d.put(k);d.put(v)};d.writeInt(e.history.size);e.history.forEach{(t,s)->d.writeLong(t);d.put(s)};d.writeLong(e.passwordChanged);d.put(e.attachment,MAX_B64);d.put(e.mime);d.put(e.appBinding);d.put(e.otpAlgorithm);d.writeInt(e.otpDigits);d.writeInt(e.otpPeriod)}};return b.toByteArray()}
    fun decode(data:ByteArray):List<Entry>{DataInputStream(ByteArrayInputStream(data)).use{d->val version=d.readInt();require(version in 1..2);val n=d.readInt();require(n in 0..10000);val items=List(n){val e=Entry(d.get(),Kind.valueOf(d.get()),d.get(),d.get(),d.get(),d.get(),d.get(),d.get(),d.readBoolean(),d.readLong());if(version==1)e else {val vault=d.get();val f=d.readInt();require(f in 0..50);val fields=List(f){d.get() to d.get()};val h=d.readInt();require(h in 0..20);val hist=List(h){d.readLong() to d.get()};e.copy(vault=vault,fields=fields,history=hist,passwordChanged=d.readLong(),attachment=d.get(MAX_B64),mime=d.get(),appBinding=d.get(),otpAlgorithm=d.get(),otpDigits=d.readInt(),otpPeriod=d.readInt())}};require(d.available()==0&&items.map{it.id}.distinct().size==items.size);return items}}
    fun weak(s:String):Boolean=s.length<12||s.lowercase() in setOf("password1234","123456789012","qwertyuiop12","passwordpassword","1234567890ab")||s.toSet().size<5
    fun repeated(entries:List<Entry>):Set<String> = entries.filter{it.kind==Kind.LOGIN&&it.secret.isNotEmpty()}.groupBy{it.secret}.values.filter{it.size>1}.flatten().map{it.id}.toSet()
    fun update(old:Entry,new:Entry,now:Long=System.currentTimeMillis(),recordHistory:Boolean=true):Entry=if(old.kind==Kind.LOGIN&&old.secret!=new.secret) new.copy(modified=now,passwordChanged=now,history=if(recordHistory)(listOf(old.passwordChanged to old.secret)+new.history).filter{it.second.isNotEmpty()}.take(20) else new.history) else new.copy(modified=now)
    fun stale(e:Entry,now:Long)=e.kind==Kind.LOGIN&&now-e.passwordChanged>365L*86400000L
}
