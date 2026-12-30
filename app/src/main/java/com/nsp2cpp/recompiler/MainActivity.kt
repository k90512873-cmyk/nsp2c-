package com.nsp2cpp.recompiler

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.os.StatFs
import android.provider.OpenableColumns
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

data class QueuedPackage(
    val uri: Uri,
    val name: String,
    val sizeBytes: Long,
    val inspectionTag: String
)

class MainActivity : AppCompatActivity() {

    companion object {
        init {
            System.loadLibrary("nsp2cpp_core")
        }
    }

    private external fun nativeLoadKeys(keysDirPath: String): String
    private external fun nativeInspectPackage(fd: Int, fileName: String): String
    private external fun nativeRecompileBatch(
        fds: IntArray,
        names: Array<String>,
        outputDirPath: String
    ): String

    private lateinit var layoutKeysSetup: LinearLayout
    private lateinit var layoutImportManager: LinearLayout
    private lateinit var tvKeysStatus: TextView
    private lateinit var tvImportedFilesList: TextView
    private lateinit var scrollLog: ScrollView
    private lateinit var progressRecompile: ProgressBar
    private lateinit var btnStartRecompile: Button
    private lateinit var btnImportAnyFiles: Button

    private val packageQueue = mutableListOf<QueuedPackage>()

    private val selectKeysFolderLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { treeUri ->
            if (treeUri != null) {
                contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
                handleKeysFolder(treeUri)
            }
        }

    private val importAnyFilesLauncher =
        registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
            if (uris.isNotEmpty()) {
                handleImportedFiles(uris)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        layoutKeysSetup = findViewById(R.id.layoutKeysSetup)
        layoutImportManager = findViewById(R.id.layoutImportManager)
        tvKeysStatus = findViewById(R.id.tvKeysStatus)
        tvImportedFilesList = findViewById(R.id.tvImportedFilesList)
        scrollLog = findViewById(R.id.scrollLog)
        progressRecompile = findViewById(R.id.progressRecompile)
        btnStartRecompile = findViewById(R.id.btnStartRecompile)
        btnImportAnyFiles = findViewById(R.id.btnImportAnyFiles)

        findViewById<Button>(R.id.btnSelectKeysFolder).setOnClickListener {
            selectKeysFolderLauncher.launch(null)
        }

        findViewById<Button>(R.id.btnChangeKeys).setOnClickListener {
            layoutImportManager.visibility = View.GONE
            layoutKeysSetup.visibility = View.VISIBLE
        }

        btnImportAnyFiles.setOnClickListener {
            importAnyFilesLauncher.launch(arrayOf("*/*"))
        }

        findViewById<Button>(R.id.btnClearQueue).setOnClickListener {
            packageQueue.clear()
            refreshQueueUI()
        }

        btnStartRecompile.setOnClickListener {
            startFullRecompilation()
        }

        val internalKeysDir = File(filesDir, "keys")
        if (File(internalKeysDir, "prod.keys").exists()) {
            if (nativeLoadKeys(internalKeysDir.absolutePath) == "OK") {
                showImportScreen()
            }
        }
    }

    private fun handleKeysFolder(treeUri: Uri) {
        val pickedDir = DocumentFile.fromTreeUri(this, treeUri) ?: return
        val prodKeysDoc = pickedDir.findFile("prod.keys")

        if (prodKeysDoc == null || !prodKeysDoc.isFile) {
            tvKeysStatus.setTextColor(0xFFFF5252.toInt())
            tvKeysStatus.text = "ОТКЛОНЕНО: В выбранной папке отсутствует prod.keys."
            return
        }

        val internalKeysDir = File(filesDir, "keys").apply { mkdirs() }
        copyDocumentToFile(prodKeysDoc.uri, File(internalKeysDir, "prod.keys"))

        pickedDir.findFile("title.keys")?.let { titleDoc ->
            if (titleDoc.isFile) {
                copyDocumentToFile(titleDoc.uri, File(internalKeysDir, "title.keys"))
            }
        }

        val res = nativeLoadKeys(internalKeysDir.absolutePath)
        if (res == "OK") {
            showImportScreen()
        } else {
            tvKeysStatus.setTextColor(0xFFFF5252.toInt())
            tvKeysStatus.text = "ОШИБКА КЛЮЧЕЙ: $res"
        }
    }

    private fun showImportScreen() {
        layoutKeysSetup.visibility = View.GONE
        layoutImportManager.visibility = View.VISIBLE
    }

    private fun handleImportedFiles(uris: List<Uri>) {
        for (uri in uris) {
            val (name, size) = getFileMetadata(uri)
            val pfd = contentResolver.openFileDescriptor(uri, "r") ?: continue
            val tag = pfd.use { nativeInspectPackage(it.detachFd(), name) }
            packageQueue.add(QueuedPackage(uri, name, size, tag))
        }
        refreshQueueUI()
    }

    private fun refreshQueueUI() {
        if (packageQueue.isEmpty()) {
            tvImportedFilesList.text = "Очередь пуста. Нажмите «Импорт файлов» ниже."
            btnStartRecompile.isEnabled = false
            return
        }
        val sb = StringBuilder()
        var hasBase = false
        packageQueue.forEachIndexed { index, item ->
            if (item.inspectionTag.startsWith("BASE_PROGRAM")) hasBase = true
            val mb = item.sizeBytes / (1024 * 1024)
            sb.append("[${index + 1}] ${item.name} (${mb} МБ)\n")
            sb.append("    -> ${item.inspectionTag}\n\n")
        }
        tvImportedFilesList.text = sb.toString()
        btnStartRecompile.isEnabled = hasBase
    }

    private fun startFullRecompilation() {
        val totalInputBytes = packageQueue.sumOf { it.sizeBytes }
        val stat = StatFs(Environment.getExternalStorageDirectory().path)
        val freeBytes = stat.availableBlocksLong * stat.blockSizeLong

        if (freeBytes < totalInputBytes * 2) {
            tvImportedFilesList.append("\n[ОШИБКА ПАМЯТИ] Недостаточно места на диске для распаковки RomFS и генерации C++.")
            return
        }

        btnStartRecompile.isEnabled = false
        btnImportAnyFiles.isEnabled = false
        progressRecompile.visibility = View.VISIBLE
        tvImportedFilesList.append("\n--- ЗАПУСК ДЕШИФРОВКИ И ЛИФТИНГА ARM64 -> C++20 ---\n")

        lifecycleScope.launch(Dispatchers.IO) {
            val outputDir = File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                "NSP2CPP_Output"
            ).apply { mkdirs() }

            val fds = IntArray(packageQueue.size)
            val names = Array(packageQueue.size) { "" }

            for (i in packageQueue.indices) {
                val pfd = contentResolver.openFileDescriptor(packageQueue[i].uri, "r")
                fds[i] = pfd?.detachFd() ?: -1
                names[i] = packageQueue[i].name
            }

            val report = nativeRecompileBatch(fds, names, outputDir.absolutePath)

            withContext(Dispatchers.Main) {
                progressRecompile.visibility = View.GONE
                btnStartRecompile.isEnabled = true
                btnImportAnyFiles.isEnabled = true
                tvImportedFilesList.append("\n$report\n")
                scrollLog.post { scrollLog.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }

    private fun copyDocumentToFile(srcUri: Uri, dstFile: File) {
        contentResolver.openInputStream(srcUri)?.use { input ->
            FileOutputStream(dstFile).use { output -> input.copyTo(output) }
        }
    }

    private fun getFileMetadata(uri: Uri): Pair<String, Long> {
        var name = "file.bin"
        var size = 0L
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) name = cursor.getString(nameIdx)
                if (sizeIdx >= 0) size = cursor.getLong(sizeIdx)
            }
        }
        return Pair(name, size)
    }
}
