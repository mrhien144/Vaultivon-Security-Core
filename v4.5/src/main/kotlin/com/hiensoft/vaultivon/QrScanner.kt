package com.hiensoft.vaultivon
import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.journeyapps.barcodescanner.*
import com.google.zxing.BarcodeFormat
@Composable fun QrScanner(onCode:(String)->Unit,onCancel:()->Unit){val c=LocalContext.current;var granted by remember{mutableStateOf(ContextCompat.checkSelfPermission(c,Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED)};val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){granted=it};var view by remember{mutableStateOf<DecoratedBarcodeView?>(null)};var handled by remember{mutableStateOf(false)};val latest by rememberUpdatedState(onCode);DisposableEffect(view){onDispose{view?.pause()}};Column{if(!granted){Button({permission.launch(Manifest.permission.CAMERA)}){Text("Allow camera / Cho phép camera")}}else AndroidView(factory={ctx->DecoratedBarcodeView(ctx).apply{barcodeView.decoderFactory=DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE));setStatusText("Scan TOTP QR");decodeContinuous(object:BarcodeCallback{override fun barcodeResult(result:BarcodeResult){if(!handled){handled=true;pause();latest(result.text)}}});resume();view=this}},modifier=Modifier.fillMaxWidth().height(280.dp));TextButton(onCancel){Text("Cancel / Hủy")}}}
