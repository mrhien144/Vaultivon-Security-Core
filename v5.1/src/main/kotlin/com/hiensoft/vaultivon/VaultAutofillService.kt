package com.hiensoft.vaultivon
import android.app.*
import android.app.assist.AssistStructure
import android.content.*
import android.content.pm.PackageManager
import android.os.*
import android.service.autofill.*
import android.view.WindowManager
import android.view.autofill.*
import android.widget.*
import android.text.InputType
import java.security.MessageDigest
import java.util.concurrent.Executors

/** Native apps only. Explicit binding to package AND signing certificate. No browser/webview filling. */
object FillTarget {
    data class Fields(val pkg:String,val username:AutofillId?,val password:AutofillId)
    fun parse(s:AssistStructure):Fields? {
        val pkg=s.activityComponent?.packageName?:return null
        if(pkg=="com.hiensoft.vaultivon")return null
        val users=mutableListOf<AutofillId>();val passwords=mutableListOf<AutofillId>();var web=false;var count=0
        fun visit(n:AssistStructure.ViewNode,depth:Int){if(depth>80||++count>4000){web=true;return};if(n.webDomain!=null||n.className?.contains("WebView",true)==true)web=true;val id=n.autofillId;val hints=n.autofillHints.orEmpty().map{it.lowercase()};if(id!=null){if(hints.any{it=="password"})passwords.add(id);if(hints.any{it=="username"||it=="emailaddress"})users.add(id)};for(i in 0 until n.childCount)visit(n.getChildAt(i),depth+1)}
        for(i in 0 until s.windowNodeCount)visit(s.getWindowNodeAt(i).rootViewNode,0)
        if(web||passwords.distinct().size!=1||users.distinct().size>1)return null
        return Fields(pkg,users.firstOrNull(),passwords.first())
    }
    @Suppress("DEPRECATION") fun binding(c:Context,pkg:String):String?=runCatching{val pm=c.packageManager;val signatures=if(Build.VERSION.SDK_INT>=28)pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners else pm.getPackageInfo(pkg,PackageManager.GET_SIGNATURES).signatures;val hashes=signatures?.map{MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString(""){b->"%02x".format(b.toInt() and 255)}}?.sorted().orEmpty();require(hashes.isNotEmpty());pkg+":"+hashes.joinToString(",")}.getOrNull()
    fun label(c:Context,t:String)=RemoteViews(c.packageName,android.R.layout.simple_list_item_1).apply{setTextViewText(android.R.id.text1,t)}
}
class VaultAutofillService:AutofillService(){override fun onFillRequest(request:FillRequest,cancellationSignal:CancellationSignal,callback:FillCallback){val target=request.fillContexts.lastOrNull()?.structure?.let{FillTarget.parse(it)};if(target==null||cancellationSignal.isCanceled||FillTarget.binding(this,target.pkg)==null){callback.onSuccess(null);return};val intent=Intent(this,AutofillAuthActivity::class.java).setAction("com.hiensoft.vaultivon.AUTH."+java.util.UUID.randomUUID()).putExtra("target",target.pkg);val pi=PendingIntent.getActivity(this,0,intent,PendingIntent.FLAG_ONE_SHOT or (if(Build.VERSION.SDK_INT>=31)PendingIntent.FLAG_MUTABLE else 0));val ids=listOfNotNull(target.username,target.password).toTypedArray();callback.onSuccess(FillResponse.Builder().setAuthentication(ids,pi.intentSender,FillTarget.label(this,"Unlock Vaultivon · ${target.pkg}")).build())};override fun onSaveRequest(request:SaveRequest,callback:SaveCallback){callback.onFailure("Open Vaultivon to save credentials")}}
class AutofillAuthActivity:Activity(){private val executor=Executors.newSingleThreadExecutor();private var generation=0;private var active=true;private var items=emptyList<Entry>();private lateinit var root:LinearLayout;private var target:FillTarget.Fields?=null;private var binding:String?=null
    @Suppress("DEPRECATION") override fun onCreate(b:Bundle?){super.onCreate(b);if(android.os.Build.VERSION.SDK_INT>=33)setRecentsScreenshotEnabled(false);SecureWindow.apply(window);window.decorView.importantForAutofill=android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS;setResult(RESULT_CANCELED);val s=intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE);val t=s?.let{FillTarget.parse(it)};if(t==null||t.pkg!=intent.getStringExtra("target")){finish();return};target=t;binding=FillTarget.binding(this,t.pkg);if(binding==null){finish();return};root=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;setPadding(32,48,32,32)};setContentView(ScrollView(this).apply{addView(root)});root.addView(TextView(this).apply{text="Vaultivon · Unlock to fill\nTarget app: ${t.pkg}";textSize=18f});val password=EditText(this).apply{hint="Master password";inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD};root.addView(password);val message=TextView(this);val button=Button(this).apply{text="Unlock";setOnClickListener{val chars=password.text.toString().toCharArray();password.text.clear();isEnabled=false;val token=++generation;executor.execute{var k:ByteArray?=null;var plain:ByteArray?=null;try{val blob=VaultStore(this@AutofillAuthActivity).read();val key=VaultCrypto.derive(chars,VaultCrypto.getSalt(blob));k=key;val p=VaultCrypto.open(blob,key);plain=p;val list=VaultData.decode(p).filter{it.kind==Kind.LOGIN&&it.appBinding==binding};runOnUiThread{if(active&&token==generation&&!isFinishing){items=list;showChoices(t)}}}catch(_:Exception){runOnUiThread{if(active&&token==generation){message.text="Incorrect password or unavailable vault";isEnabled=true}}}finally{chars.fill('\u0000');k?.fill(0);plain?.fill(0)}}}};root.addView(button);root.addView(message)}
    private fun showChoices(t:FillTarget.Fields){root.removeAllViews();root.addView(TextView(this).apply{text="Select a credential for ${t.pkg}. Only explicitly bound records are shown."});if(items.isEmpty())root.addView(TextView(this).apply{text="No matching record. Bind the installed app in the Vaultivon record editor first."});items.forEach{e->root.addView(Button(this).apply{text="${e.title} · ${e.user}";setOnClickListener{if(!active||FillTarget.binding(this@AutofillAuthActivity,t.pkg)!=binding){finish();return@setOnClickListener};AlertDialog.Builder(this@AutofillAuthActivity).setTitle("Fill into ${t.pkg}?").setMessage("Release the selected username and password to this app.").setNegativeButton("Cancel",null).setPositiveButton("Fill"){_,_->if(!active||FillTarget.binding(this@AutofillAuthActivity,t.pkg)!=binding){finish();return@setPositiveButton};val builder=Dataset.Builder(FillTarget.label(this@AutofillAuthActivity,"Vaultivon"));t.username?.let{builder.setValue(it,AutofillValue.forText(e.user))};builder.setValue(t.password,AutofillValue.forText(e.secret));setResult(RESULT_OK,Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT,FillResponse.Builder().addDataset(builder.build()).build()));finish()}.create().apply{window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);show();window?.let(SecureWindow::apply)}}})};root.addView(Button(this).apply{text="Cancel";setOnClickListener{finish()}})}
    override fun dispatchTouchEvent(event:android.view.MotionEvent):Boolean{if(SecureWindow.obscured(event))return true;return super.dispatchTouchEvent(event)}
    override fun onStop(){active=false;generation++;items=emptyList();if(::root.isInitialized)root.removeAllViews();if(!isFinishing)finish();super.onStop()}
    override fun onDestroy(){executor.shutdownNow();super.onDestroy()}
}
