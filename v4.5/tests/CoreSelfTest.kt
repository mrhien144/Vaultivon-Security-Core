package com.hiensoft.vaultivon


class CoreTest {
    fun dualPortableBackup(){
        val pass="dummy old master passphrase";val code=VaultCrypto.newRecoveryKey();val salt=VaultCrypto.salt();val k=VaultCrypto.derive(pass.toCharArray(),salt)
        val items=listOf(Entry(title="Dummy account",secret="fake"),Entry(kind=Kind.NOTE,title="Dummy note"));val plain=VaultData.encode(items);val local=VaultCrypto.seal(plain,k,salt,VaultCrypto.securityTag(code,k,salt));val original=local.clone()
        val config=DualBackup.configure(local,pass,code);assertTrue(DualBackup.matches(config,local));assertTrue(runCatching{DualBackup.configure(local,"wrong password",code)}.isFailure);assertTrue(runCatching{DualBackup.configure(local,pass,VaultCrypto.newRecoveryKey())}.isFailure)
        val blob=DualBackup.seal(local,config);DualBackup.validate(blob);assertTrue(DualBackup.isDual(blob));assertFalse(blob.contentEquals(DualBackup.seal(local,config)));assertArrayEquals(local,DualBackup.open(blob,pass,code.lowercase().replace("-"," ")))
        for((p,c) in listOf(pass to "","" to code,"wrong password" to code,pass to VaultCrypto.newRecoveryKey())){assertTrue(runCatching{DualBackup.open(blob,p,c)}.isFailure);assertTrue(runCatching{RestoreChecks.count(blob,p,c)}.isFailure)}
        assertEquals(2,RestoreChecks.count(blob,pass,code));assertTrue(runCatching{VaultCrypto.getSalt(blob)}.isFailure);assertTrue(runCatching{RestoreChecks.count(local,pass,code)}.isFailure)
        for(index in listOf(8,80,blob.size/2,blob.lastIndex)){val tampered=blob.clone();tampered[index]=(tampered[index].toInt() xor 1).toByte();assertTrue(runCatching{DualBackup.open(tampered,pass,code)}.isFailure)}
        assertTrue(runCatching{DualBackup.validate(blob.copyOf(10))}.isFailure);assertArrayEquals(original,local)
        val changed=VaultCrypto.seal(VaultData.encode(items+Entry(title="Added")),k,salt,VaultCrypto.envelope(local));assertTrue(DualBackup.matches(config,changed));val later=DualBackup.seal(changed,config);val restored=DualBackup.open(later,pass,code);assertEquals(3,RestoreChecks.count(later,pass,code));assertArrayEquals(config,DualBackup.restoredConfig(later,restored))
        val newSalt=VaultCrypto.salt();val newPass="dummy new master passphrase";val newKey=VaultCrypto.derive(newPass.toCharArray(),newSalt);val rekeyed=VaultCrypto.seal(plain,newKey,newSalt,VaultCrypto.securityTag(code,newKey,newSalt));assertFalse(DualBackup.matches(config,rekeyed));assertTrue(runCatching{DualBackup.seal(rekeyed,config)}.isFailure);val migrated=DualBackup.seal(rekeyed,DualBackup.configure(rekeyed,newPass,code));assertEquals(2,RestoreChecks.count(migrated,newPass,code));assertTrue(runCatching{DualBackup.open(migrated,pass,code)}.isFailure);assertEquals(2,RestoreChecks.count(blob,pass,code))
        for(magic in listOf("VLT1","VLT2","VLT3")){val old=blob.clone();magic.toByteArray().copyInto(old);assertTrue(runCatching{DualBackup.validate(old)}.isFailure);assertTrue(runCatching{RestoreChecks.count(old,pass,code)}.isFailure)}
        k.fill(0);newKey.fill(0);plain.fill(0)
    }
    fun restorePreflight(){
        val password="old dummy master password";val code=VaultCrypto.newRecoveryKey();val salt=VaultCrypto.salt();val k=VaultCrypto.derive(password.toCharArray(),salt)
        val plain=VaultData.encode(listOf(Entry(title="Dummy A"),Entry(kind=Kind.NOTE,title="Dummy B")))
        val blob=VaultCrypto.seal(plain,k,salt,VaultCrypto.securityTag(code,k,salt));val original=blob.clone()
        assertEquals(2,RestoreChecks.countLocal(blob,password,code.replace("-"," ").lowercase()));assertArrayEquals(original,blob)
        for((p,c) in listOf(password to "","" to code,"wrong password" to code,password to VaultCrypto.newRecoveryKey()))assertTrue(runCatching{RestoreChecks.countLocal(blob,p,c)}.isFailure)
        assertTrue(runCatching{RestoreChecks.count(ByteArray(64),password,code)}.exceptionOrNull() is RestoreChecks.FormatError)
        val malformed=VaultCrypto.seal(byteArrayOf(1,2,3),k,salt,VaultCrypto.securityTag(code,k,salt));assertTrue(runCatching{RestoreChecks.countLocal(malformed,password,code)}.exceptionOrNull() is RestoreChecks.DataError)
        val tampered=blob.clone();tampered[tampered.lastIndex]=(tampered.last().toInt() xor 1).toByte();assertTrue(runCatching{RestoreChecks.countLocal(tampered,password,code)}.isFailure)
        val unconfigured=VaultCrypto.seal(plain,k,salt);assertTrue(runCatching{RestoreChecks.countLocal(unconfigured,password,code)}.isFailure)
    }
    fun localUpgradeOnly(){
        val pass="dummy upgrade password";val salt=VaultCrypto.salt();val k=VaultCrypto.derive(pass.toCharArray(),salt);val plain=VaultData.encode(listOf(Entry(title="keep this")))
        for(magic in listOf("VLT1","VLT2")){
            val nonce=VaultCrypto.randomBytes(12);val header=magic.toByteArray()+salt+(if(magic=="VLT2")VaultCrypto.randomBytes(60)else byteArrayOf())+nonce
            val cipher=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,javax.crypto.spec.SecretKeySpec(k,"AES"),javax.crypto.spec.GCMParameterSpec(128,nonce));cipher.updateAAD(header);val old=header+cipher.doFinal(plain)
            assertTrue(VaultCrypto.isLegacyLocal(old));assertArrayEquals(salt,VaultCrypto.localSaltForUnlock(old));assertArrayEquals(plain,VaultCrypto.openLocalForUpgrade(old,k));assertTrue(runCatching{VaultCrypto.getSalt(old)}.isFailure);assertTrue(runCatching{VaultCrypto.recover(old,pass,VaultCrypto.newRecoveryKey())}.isFailure);assertTrue(runCatching{DualBackup.validate(old)}.isFailure)
            val newSalt=VaultCrypto.salt();val nk=VaultCrypto.derive(pass.toCharArray(),newSalt);val migrated=VaultCrypto.seal(plain,nk,newSalt);assertFalse(VaultCrypto.isLegacyLocal(migrated));assertArrayEquals(plain,VaultCrypto.open(migrated,nk));assertFalse(VaultCrypto.hasRecovery(migrated));nk.fill(0)
        };k.fill(0);plain.fill(0)
    }
    fun vaultRoundTripAndTamper() {
        val salt=VaultCrypto.salt();val key=VaultCrypto.derive("test master password only".toCharArray(),salt)
        val other=VaultCrypto.derive("incorrect password".toCharArray(),salt)
        val entries=listOf(Entry(kind=Kind.LOGIN,title="Example",user="demo",secret="dummy-secret",notes="Tiếng Việt"),Entry(kind=Kind.NOTE,title="Private note",notes="hello"))
        val plain=VaultData.encode(entries);val first=VaultCrypto.seal(plain,key,salt);val second=VaultCrypto.seal(plain,key,salt)
        assertEquals(entries,VaultData.decode(VaultCrypto.open(first,key)));assertFalse(first.contentEquals(second));assertArrayEquals(salt,VaultCrypto.getSalt(first));assertFalse(String(first,Charsets.ISO_8859_1).contains("dummy-secret"))
        assertTrue(runCatching{VaultCrypto.open(first,other)}.isFailure)
        for(i in listOf(4,20,32,first.lastIndex)){val tampered=first.clone();tampered[i]=(tampered[i].toInt() xor 1).toByte();assertTrue(runCatching{VaultCrypto.open(tampered,key)}.isFailure)}
        key.fill(0);other.fill(0);plain.fill(0)
    }
    fun otpRfc6238Sha1(){val secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";val vectors=listOf(59L to "94287082",1111111109L to "07081804",1111111111L to "14050471",1234567890L to "89005924",2000000000L to "69279037",20000000000L to "65353130");vectors.forEach{(t,v)->assertEquals(v,VaultCrypto.totp(secret,t,8))};assertEquals("287082",VaultCrypto.totp(secret,59));assertTrue(runCatching{VaultCrypto.totp("INVALID!!!",59)}.isFailure)}
    fun generator(){repeat(200){val s=VaultCrypto.generate(24,true,true,true,true);assertEquals(24,s.length);assertTrue(s.any{it.isUpperCase()});assertTrue(s.any{it.isLowerCase()});assertTrue(s.any{it.isDigit()});assertTrue(s.any{!it.isLetterOrDigit()})};assertTrue(VaultCrypto.generate(16,false,false,true,false).all{it.isDigit()});assertTrue(runCatching{VaultCrypto.generate(20,false,false,false,false)}.isFailure);assertEquals(10,VaultCrypto.passphrase(10).split('-').size);assertTrue(runCatching{VaultCrypto.passphrase(1)}.isFailure)}
    fun decodeLimitsAndDuplicates(){val e=Entry(title="Test");assertTrue(runCatching{VaultData.decode(VaultData.encode(listOf(e,e)))}.isFailure);assertTrue(runCatching{VaultData.decode(byteArrayOf(0,0,0,1,127,0,0,0))}.isFailure);assertTrue(runCatching{VaultCrypto.getSalt(ByteArray(50))}.isFailure);assertTrue(runCatching{VaultData.decode(VaultData.encode(listOf(e))+byteArrayOf(1))}.isFailure)}
    fun audit(){val a=Entry(secret="reused123456");val b=Entry(secret=a.secret);val c=Entry(kind=Kind.NOTE,secret=a.secret);assertEquals(setOf(a.id,b.id),VaultData.repeated(listOf(a,b,c)));assertTrue(VaultData.weak("1234"));assertFalse(VaultData.weak("uniqueLongPassword42!"))}
    fun expandedData(){val base=Entry(title="Sample",secret="old-pass",vault="Work",fields=listOf("label" to "value"),attachment="YWJj",mime="text/plain",appBinding="example:abc");val revised=VaultData.update(base,base.copy(secret="new-pass"),123L);assertEquals(listOf(base.passwordChanged to "old-pass"),revised.history);assertEquals(123L,revised.passwordChanged);assertEquals(listOf(revised),VaultData.decode(VaultData.encode(listOf(revised))));val decoded=OtpUri.parse("otpauth://totp/Example%3Aalice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8");assertEquals("alice",decoded.user);assertEquals("94287082",VaultCrypto.totp(decoded.secret,59,decoded.otpDigits,decoded.otpAlgorithm,decoded.otpPeriod));assertTrue(runCatching{OtpUri.parse("otpauth://hotp/test?secret=ABC")}.isFailure);assertTrue(runCatching{OtpUri.parse("otpauth://totp/test?secret=ABC&secret=DEF")}.isFailure)}
    fun recoveryAndMigration(){
        val items=listOf(Entry(title="one"),Entry(title="two"),Entry(title="three"));val plain=VaultData.encode(items);val salt=VaultCrypto.salt();val password="test original passphrase";val key=VaultCrypto.derive(password.toCharArray(),salt)
        val code=VaultCrypto.newRecoveryKey();val env=VaultCrypto.securityTag(code,key,salt);val blob=VaultCrypto.seal(plain,key,salt,env)
        assertEquals(32,env.size);assertTrue(VaultCrypto.validRecovery(code));assertTrue(VaultCrypto.validRecovery(code.replace("-"," ").lowercase()));assertFalse(VaultCrypto.validRecovery(code.dropLast(1)));assertFalse(VaultCrypto.validRecovery("G"+code.drop(1)));assertTrue(VaultCrypto.hasRecovery(blob));assertArrayEquals(env,VaultCrypto.envelope(blob)!!)
        val recovered=VaultCrypto.recover(blob,password,code.lowercase());assertArrayEquals(key,recovered);assertEquals(items,VaultData.decode(VaultCrypto.open(blob,recovered)))
        for((p,c) in listOf(password to "","" to code,"wrong password" to code,password to VaultCrypto.newRecoveryKey()))assertTrue(runCatching{VaultCrypto.recover(blob,p,c)}.isFailure)
        for(i in listOf(0,4,20,32,51,52,63,64,blob.lastIndex)){val bad=blob.clone();bad[i]=(bad[i].toInt() xor 1).toByte();assertTrue(runCatching{VaultCrypto.open(bad,key)}.isFailure)}
        val newSalt=VaultCrypto.salt();val newPass="new master passphrase";val newKey=VaultCrypto.derive(newPass.toCharArray(),newSalt);val updated=VaultCrypto.seal(plain,newKey,newSalt,VaultCrypto.securityTag(code,newKey,newSalt));assertTrue(runCatching{VaultCrypto.recover(updated,password,code)}.isFailure);assertEquals(items,VaultData.decode(VaultCrypto.open(updated,VaultCrypto.recover(updated,newPass,code))))
        val afterEdit=VaultCrypto.seal(VaultData.encode(items+Entry(title="new")),newKey,newSalt,VaultCrypto.envelope(updated));assertEquals(4,RestoreChecks.countLocal(afterEdit,newPass,code));key.fill(0);recovered.fill(0);newKey.fill(0);plain.fill(0)
    }
    fun migrationV1(){val out=java.io.ByteArrayOutputStream();java.io.DataOutputStream(out).use{d->d.writeInt(1);d.writeInt(1);for(s in listOf("legacy","LOGIN","old title","alice","old secret","","","")){val b=s.toByteArray();d.writeInt(b.size);d.write(b)};d.writeBoolean(false);d.writeLong(100L)};val e=VaultData.decode(out.toByteArray()).single();assertEquals("legacy",e.id);assertEquals("old secret",e.secret);assertEquals("Personal",e.vault);assertEquals(100L,e.passwordChanged)}

}

private fun assertTrue(v:Boolean)=check(v)
private fun assertFalse(v:Boolean)=check(!v)
private fun assertEquals(a:Any?,b:Any?)=check(a==b){"Expected $a, got $b"}
private fun assertArrayEquals(a:ByteArray,b:ByteArray)=check(a.contentEquals(b))
fun main(){val t=CoreTest();val tests=listOf("AES-GCM round trip, wrong password, tamper detection" to t::vaultRoundTripAndTamper,"RFC 6238 SHA-1 vectors" to t::otpRfc6238Sha1,"SecureRandom generator properties" to t::generator,"Parser limits and duplicate IDs" to t::decodeLimitsAndDuplicates,"Password audit heuristics" to t::audit,"Expanded records and OTP URI" to t::expandedData,"Legacy v1 migration" to t::migrationV1,"Local dual-secret recovery, tamper, rekey" to t::recoveryAndMigration,"Read-only recovery verification (both credentials, format, data, tamper)" to t::restorePreflight);tests.plus("Local password-only upgrade, no legacy backup import" to t::localUpgradeOnly).plus("VLT4 dual credentials, strict rejection, tamper, rekey, public-only backup" to t::dualPortableBackup).forEach{(name,test)->test();println("PASS: $name")};println("11/11 core test groups passed; Android integration NOT tested.")}
