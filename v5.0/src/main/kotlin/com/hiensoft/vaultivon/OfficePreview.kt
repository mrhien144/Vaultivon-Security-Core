package com.hiensoft.vaultivon
import android.content.Context
import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.os.*
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import org.xmlpull.v1.XmlPullParser
import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream

/** Read-only previews, never writes decrypted files to disk. */
object OfficePreview {
    data class PdfPage(val bitmap:Bitmap,val count:Int)
    fun pdf(context:Context,bytes:ByteArray,index:Int):PdfPage {
        val thread=HandlerThread("Vaultivon-pdf").apply{start()}
        try {
            val descriptor=requireNotNull(context.getSystemService(StorageManager::class.java)).openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY,object:ProxyFileDescriptorCallback(){override fun onGetSize()=bytes.size.toLong();override fun onRead(offset:Long,size:Int,data:ByteArray):Int{if(offset<0)throw ErrnoException("read",OsConstants.EINVAL);if(offset>=bytes.size)return 0;val n=minOf(size,bytes.size-offset.toInt());bytes.copyInto(data,0,offset.toInt(),offset.toInt()+n);return n};override fun onRelease(){}},Handler(thread.looper))
            val renderer=try{PdfRenderer(descriptor)}catch(e:Exception){descriptor.close();throw e}
            renderer.use{r->require(r.pageCount>0);r.openPage(index.coerceIn(0,r.pageCount-1)).use{page->val ratio=minOf(1.5,1400.0/maxOf(page.width,page.height).coerceAtLeast(1));val bitmap=Bitmap.createBitmap((page.width*ratio).toInt().coerceAtLeast(1),(page.height*ratio).toInt().coerceAtLeast(1),Bitmap.Config.ARGB_8888);bitmap.eraseColor(android.graphics.Color.WHITE);page.render(bitmap,null,null,PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY);return PdfPage(bitmap,r.pageCount)}}
        }finally{thread.quitSafely()}
    }
    fun text(bytes:ByteArray,docx:Boolean):String {val out=StringBuilder();var expanded=0;var count=0;ZipInputStream(ByteArrayInputStream(bytes)).use{zip->while(count++<200&&expanded<4*1024*1024&&out.length<16000){val entry=zip.nextEntry?:break;val name=entry.name;val wanted=if(docx)name=="word/document.xml" else name=="xl/sharedStrings.xml"||name.matches(Regex("xl/worksheets/sheet[0-9]+\\.xml"));val raw=zip.readNBytesCompat(4*1024*1024-expanded+1);expanded+=raw.size;require(expanded<=4*1024*1024);if(wanted){val parser=android.util.Xml.newPullParser();parser.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL,false);parser.setInput(ByteArrayInputStream(raw),null);out.append('\n').append(name).append('\n');var depth=0;while(parser.eventType!=XmlPullParser.END_DOCUMENT&&out.length<16000){if(parser.eventType==XmlPullParser.DOCDECL)error("DOCTYPE not allowed");if(parser.eventType==XmlPullParser.START_TAG&&parser.name in listOf("t","v"))depth=parser.depth;if(parser.eventType==XmlPullParser.TEXT&&depth>0)out.append(parser.text.take(16000-out.length)).append(' ');if(parser.eventType==XmlPullParser.END_TAG&&parser.depth==depth)depth=0;if(parser.eventType==XmlPullParser.END_TAG&&parser.name in listOf("p","row"))out.append('\n');parser.next()}};raw.fill(0);zip.closeEntry()}};return out.toString().take(16000)}
}
