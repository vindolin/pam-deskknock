package dev.deskknock.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Log
import android.util.Size
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.EnumMap
import kotlin.math.roundToInt

/** Camera QR scanner used only for the one-time Linux pairing flow. */
class QrScanActivity : Activity(), TextureView.SurfaceTextureListener {
    private lateinit var textureView: TextureView
    private val handlerThread = HandlerThread("deskknock-qr").apply { start() }
    private val handler = Handler(handlerThread.looper)
    private var camera: CameraDevice? = null
    private var reader: ImageReader? = null
    private var session: CameraCaptureSession? = null
    private var lastDecodeMs = 0L
    private var finished = false
    private var wanted = false
    private var previewSize: Size? = null
    private var previewSwapAxes = false
    private var parentWidth = 0
    private var parentHeight = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        textureView = TextureView(this).apply {
            surfaceTextureListener = this@QrScanActivity
        }
        root.addView(
            textureView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ),
        )
        val hint = TextView(this).apply {
            text = "Scan the QR code from deskknock-setup --pair"
            setTextColor(Color.WHITE)
            textSize = 16f
            gravity = Gravity.CENTER
            setBackgroundColor(Color.argb(150, 0, 0, 0))
            setPadding(24, 24, 24, 24)
        }
        root.addView(
            hint,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            ).apply { bottomMargin = 48 },
        )
        setContentView(root)
        if (checkSelfPermission(Manifest.permission.CAMERA) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
        } else {
            wanted = true
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_CAMERA) return
        if (grantResults.isNotEmpty() &&
            grantResults[0] == PackageManager.PERMISSION_GRANTED
        ) {
            wanted = true
            if (textureView.isAvailable) openCamera()
        } else {
            Toast.makeText(this, "Camera permission required to scan QR", Toast.LENGTH_SHORT).show()
            finish()
        }
    }

    override fun onPause() {
        super.onPause()
        closeCamera()
    }

    override fun onDestroy() {
        super.onDestroy()
        handlerThread.quitSafely()
    }

    override fun onSurfaceTextureAvailable(
        surface: SurfaceTexture,
        width: Int,
        height: Int,
    ) {
        if (parentWidth == 0 || parentHeight == 0) {
            parentWidth = width
            parentHeight = height
        }
        if (wanted &&
            checkSelfPermission(Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            openCamera()
        }
        fitPreviewToParent()
    }

    override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
        fitPreviewToParent()
    }

    /** Center-crop the preview to fill the screen without stretching it. */
    private fun fitPreviewToParent() {
        val size = previewSize ?: return
        if (parentWidth <= 0 || parentHeight <= 0) return
        val contentAspect = if (previewSwapAxes) {
            size.height.toFloat() / size.width.toFloat()
        } else {
            size.width.toFloat() / size.height.toFloat()
        }
        val viewAspect = parentWidth.toFloat() / parentHeight.toFloat()
        val targetW: Int
        val targetH: Int
        if (contentAspect > viewAspect) {
            targetH = parentHeight
            targetW = (parentHeight * contentAspect).roundToInt()
        } else {
            targetW = parentWidth
            targetH = (parentWidth / contentAspect).roundToInt()
        }
        val lp = textureView.layoutParams
        if (lp != null && lp.width == targetW && lp.height == targetH) return
        textureView.layoutParams = FrameLayout.LayoutParams(
            targetW,
            targetH,
            Gravity.CENTER,
        )
    }
    override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean = true
    override fun onSurfaceTextureUpdated(surface: SurfaceTexture) {}

    private fun openCamera() {
        if (camera != null) return
        val mgr = getSystemService(CameraManager::class.java)
        val ids = try {
            mgr.cameraIdList
        } catch (_: Exception) {
            emptyArray()
        }
        if (ids.isEmpty()) {
            Toast.makeText(this, "No camera available", Toast.LENGTH_SHORT).show()
            finish()
            return
        }
        val id = ids.firstOrNull { sel ->
            try {
                mgr.getCameraCharacteristics(sel).get(CameraCharacteristics.LENS_FACING) ==
                    CameraCharacteristics.LENS_FACING_BACK
            } catch (_: Exception) {
                false
            }
        } ?: ids[0]
        val chars = try {
            mgr.getCameraCharacteristics(id)
        } catch (_: Exception) {
            finish()
            return
        }
        val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
        val sizes = map?.getOutputSizes(ImageFormat.YUV_420_888)
        if (sizes == null || sizes.isEmpty()) {
            Toast.makeText(this, "Camera stream unavailable", Toast.LENGTH_SHORT).show()
            finish()
            return
        }
        val target = sizes
            .filter { it.width.toLong() * it.height <= 1280L * 720L }
            .maxByOrNull { it.width * it.height }
            ?: sizes.minByOrNull { it.width * it.height }!!
        val sensorOrientation =
            chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        previewSize = target
        previewSwapAxes = sensorOrientation % 180 != 0
        fitPreviewToParent()
        val ir = ImageReader.newInstance(target.width, target.height, ImageFormat.YUV_420_888, 2)
        ir.setOnImageAvailableListener({ r -> processImage(r) }, handler)
        reader = ir
        try {
            mgr.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(cam: CameraDevice) {
                    camera = cam
                    startSession(cam, ir, target)
                }

                override fun onDisconnected(cam: CameraDevice) {
                    cam.close()
                    camera = null
                }

                override fun onError(cam: CameraDevice, error: Int) {
                    cam.close()
                    camera = null
                    runOnUiThread { finish() }
                }
            }, handler)
        } catch (e: Exception) {
            Log.w(TAG, "openCamera failed", e)
            finish()
        }
    }

    private fun startSession(cam: CameraDevice, ir: ImageReader, size: Size) {
        try {
            val tex = textureView.surfaceTexture ?: return
            tex.setDefaultBufferSize(size.width, size.height)
            val preview = Surface(tex)
            val request = cam.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
            request.addTarget(preview)
            request.addTarget(ir.surface)
            request.set(
                CaptureRequest.CONTROL_AF_MODE,
                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
            )
            cam.createCaptureSession(
                listOf(preview, ir.surface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(s: CameraCaptureSession) {
                        if (camera == null) return
                        session = s
                        try {
                            s.setRepeatingRequest(request.build(), null, handler)
                        } catch (e: Exception) {
                            Log.w(TAG, "repeating request failed", e)
                        }
                    }

                    override fun onConfigureFailed(s: CameraCaptureSession) {
                        Log.w(TAG, "capture session failed")
                    }
                },
                handler,
            )
        } catch (e: Exception) {
            Log.w(TAG, "startSession failed", e)
        }
    }

    private fun processImage(reader: ImageReader) {
        if (finished) return
        val img = try {
            reader.acquireLatestImage()
        } catch (_: Exception) {
            null
        } ?: return
        try {
            val now = SystemClock.elapsedRealtime()
            if (now - lastDecodeMs < 200) return
            lastDecodeMs = now
            val w = img.width
            val h = img.height
            val plane = img.planes[0]
            val buf = plane.buffer
            val rowStride = plane.rowStride
            val y = ByteArray(w * h)
            for (row in 0 until h) {
                buf.position(row * rowStride)
                buf.get(y, row * w, w)
            }
            var text = decodeY(y, w, h)
            if (text == null) {
                // Camera sensor is normally rotated 90 degrees in portrait.
                val rot = ByteArray(w * h)
                for (yy in 0 until h) {
                    for (xx in 0 until w) {
                        rot[xx * h + (h - 1 - yy)] = y[yy * w + xx]
                    }
                }
                text = decodeY(rot, h, w)
            }
            if (text != null) {
                finished = true
                runOnUiThread {
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text))
                    finish()
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "decode failed", e)
        } finally {
            try {
                img.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun decodeY(data: ByteArray, w: Int, h: Int): String? {
        return try {
            val source = PlanarYUVLuminanceSource(data, w, h, 0, 0, w, h, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
            hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
            hints[DecodeHintType.TRY_HARDER] = java.lang.Boolean.TRUE
            val reader = MultiFormatReader()
            reader.setHints(hints)
            reader.decodeWithState(bitmap).text
        } catch (_: Exception) {
            null
        }
    }

    private fun closeCamera() {
        try {
            session?.close()
        } catch (_: Exception) {
        }
        session = null
        try {
            camera?.close()
        } catch (_: Exception) {
        }
        camera = null
        try {
            reader?.close()
        } catch (_: Exception) {
        }
        reader = null
    }

    companion object {
        const val EXTRA_QR_TEXT = "qr_text"
        private const val TAG = "DeskKnockQr"
        private const val REQ_CAMERA = 501
    }
}
