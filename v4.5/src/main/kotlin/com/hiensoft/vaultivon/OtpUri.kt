package com.hiensoft.vaultivon
import java.net.URI
import java.net.URLDecoder
object OtpUri {
    private fun dec(s:String)=URLDecoder.decode(s,"UTF-8")
    fun parse(raw:String):Entry {
        require(raw.length<=4096);val u=URI(raw);require(u.scheme=="otpauth"&&u.host=="totp"&&u.userInfo==null&&u.fragment==null)
        val p=linkedMapOf<String,String>();u.rawQuery.orEmpty().split('&').forEach{val a=it.split('=',limit=2);require(a.size==2);require(p.put(dec(a[0]),dec(a[1]))==null)}
        val title=dec(u.rawPath.removePrefix("/"));require(title.isNotBlank());val secret=p.getValue("secret");val alg=p["algorithm"]?.uppercase(java.util.Locale.ROOT)?:"SHA1";val digits=p["digits"]?.toInt()?:6;val period=p["period"]?.toInt()?:30
        VaultCrypto.totp(secret,0,digits,alg,period);return Entry(kind=Kind.OTP,title=p["issuer"]?.takeIf{it.isNotBlank()}?:title,user=title.substringAfter(':'),secret=secret,otpAlgorithm=alg,otpDigits=digits,otpPeriod=period)
    }
}
