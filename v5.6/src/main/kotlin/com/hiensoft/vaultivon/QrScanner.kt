package com.hiensoft.vaultivon

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.CameraPreview
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory

/** In-activity scanner: no external Activity, no plaintext QR in intents or logs. */
@Composable
fun QrScanner(owner: LifecycleOwner, tr: (String, String) -> String, onCode: (Entry) -> Unit, onCancel: () -> Unit) {
    val context = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var requested by remember { mutableStateOf(false) }
    var cameraFailed by remember { mutableStateOf(false) }
    var invalidQr by remember { mutableStateOf(false) }
    var attempt by remember { mutableIntStateOf(0) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    LaunchedEffect(Unit) {
        if (!granted && !requested) {
            requested = true
            permission.launch(Manifest.permission.CAMERA)
        }
    }
    BackHandler(onBack = onCancel)
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onCancel) { Text(tr("Back", "Quay lại")) }
            Text(tr("Scan 2FA QR code", "Quét mã QR 2FA"), style = MaterialTheme.typography.titleLarge)
        }
        Text(tr("Point the rear camera at a TOTP QR code. It will scan automatically.", "Đưa camera sau vào mã QR TOTP. Ứng dụng sẽ tự động quét."))
        if (!granted) {
            Text(tr("Camera permission is required. If denied permanently, enable Camera in Android app settings.", "Cần quyền camera. Nếu đã từ chối vĩnh viễn, hãy bật quyền Camera trong cài đặt ứng dụng Android."))
            Button({ permission.launch(Manifest.permission.CAMERA) }, modifier = Modifier.fillMaxWidth()) {
                Text(tr("Allow camera", "Cho phép camera"))
            }
        } else if (cameraFailed) {
            Text(tr("Unable to open the camera. Close other camera apps and try again.", "Không mở được camera. Hãy đóng ứng dụng khác đang dùng camera rồi thử lại."), color = MaterialTheme.colorScheme.error)
            Button({ cameraFailed = false; invalidQr = false; attempt++ }, modifier = Modifier.fillMaxWidth()) { Text(tr("Retry camera", "Thử lại camera")) }
        } else {
            key(attempt) {
                QrCameraPreview(owner, Modifier.fillMaxWidth().weight(1f), onCode, { invalidQr = true }, { cameraFailed = true })
            }
            if (invalidQr) Text(tr("This is not a valid TOTP setup QR. Keep scanning a supported QR code.", "Đây không phải mã QR thiết lập TOTP hợp lệ. Hãy tiếp tục quét mã phù hợp."), color = MaterialTheme.colorScheme.error)
        }
        OutlinedButton(onCancel, modifier = Modifier.fillMaxWidth()) { Text(tr("Cancel", "Hủy")) }
    }
}

@Composable
private fun QrCameraPreview(owner: LifecycleOwner, modifier: Modifier, onCode: (Entry) -> Unit, onInvalid: () -> Unit, onError: () -> Unit) {
    val context = LocalContext.current
    val latestCode by rememberUpdatedState(onCode)
    val latestInvalid by rememberUpdatedState(onInvalid)
    val latestError by rememberUpdatedState(onError)
    val scanner = remember(context) { DecoratedBarcodeView(context).apply {
        barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        setStatusText("")
    } }
    AndroidView(factory = { scanner }, modifier = modifier)
    DisposableEffect(scanner, owner) {
        var disposed = false
        var handled = false
        var running = false
        val listener = object : CameraPreview.StateListener {
            override fun previewSized() {}
            override fun previewStarted() {}
            override fun previewStopped() {}
            override fun cameraClosed() {}
            override fun cameraError(error: Exception) {
                if (!disposed && !handled) latestError()
            }
        }
        scanner.barcodeView.addStateListener(listener)
        scanner.decodeContinuous(object : BarcodeCallback {
            override fun barcodeResult(result: BarcodeResult) {
                if (disposed || handled || !running || !owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return
                // Only a valid locally parsed otpauth://totp payload completes scanning.
                val parsed = runCatching { OtpUri.parse(result.text) }.getOrNull()
                if (parsed == null) { latestInvalid(); return }
                handled = true
                running = false
                scanner.pause()
                latestCode(parsed)
            }
        })
        fun resumeCamera() {
            if (!disposed && !handled && !running) {
                running = true
                try { scanner.resume() } catch (_: Exception) { running = false; latestError() }
            }
        }
        fun pauseCamera() {
            running = false
            scanner.pause()
        }
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> resumeCamera()
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> pauseCamera()
                else -> Unit
            }
        }
        owner.lifecycle.addObserver(observer)
        if (owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) resumeCamera()
        onDispose {
            disposed = true
            owner.lifecycle.removeObserver(observer)
            scanner.barcodeView.stopDecoding()
            pauseCamera()
        }
    }
}
