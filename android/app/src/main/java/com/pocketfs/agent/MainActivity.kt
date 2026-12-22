package com.pocketfs.agent

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.media.MediaMetadataRetriever
import android.media.ThumbnailUtils
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.Settings
import android.text.TextUtils
import android.util.LruCache
import android.util.Size
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.io.File
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private enum class Page { HOME, FILES, LIST }

    private lateinit var headerTitleView: TextView
    private lateinit var statusView: TextView
    private lateinit var subHeaderBar: LinearLayout
    private lateinit var subHeaderTitle: TextView
    private lateinit var shareUrlView: TextView
    private lateinit var searchBarRow: LinearLayout
    private lateinit var searchInput: EditText
    private lateinit var contentContainer: LinearLayout
    private lateinit var shareDock: LinearLayout

    private lateinit var navHomePill: LinearLayout
    private lateinit var navFilesPill: LinearLayout
    private lateinit var navHomeLabel: TextView
    private lateinit var navFilesLabel: TextView

    private var currentPage = Page.HOME
    private var currentDir: File = Environment.getExternalStorageDirectory()
    private val dirStack = mutableListOf<Pair<File, String>>()
    private var currentListTitle = "浏览"
    private val selectedFiles = linkedSetOf<File>()
    private val ioPool = Executors.newCachedThreadPool()
    private val indexer by lazy { StorageIndexer(Environment.getExternalStorageDirectory()) }
    private val thumbCache = object : LruCache<String, Bitmap>(120) {}

    private val sessionListener: () -> Unit = {
        runOnUiThread {
            refreshStatus(null)
            if (currentPage == Page.HOME && headerTitleView.text == "设备与连接") showConnectHub()
        }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun roundBg(fillHex: String, radiusDp: Int = 18, strokeHex: String? = null): GradientDrawable {
        return GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            cornerRadius = dp(radiusDp).toFloat()
            if (strokeHex != null) {
                setStroke(dp(1), Color.parseColor(strokeHex))
            }
        }
    }

    private fun pillBtn(
        label: String,
        bgHex: String = "#F1F5F9",
        textHex: String = "#1E293B",
        strokeHex: String? = "#E2E8F0",
        onClick: () -> Unit
    ): TextView {
        return TextView(this).apply {
            text = label
            textSize = 12f
            setTextColor(Color.parseColor(textHex))
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            background = roundBg(bgHex, 20, strokeHex)
            setPadding(dp(12), dp(6), dp(12), dp(6))
            setOnClickListener { onClick() }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#F5F6FA")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        }

        val frameRoot = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#F5F6FA"))
        }

        val mainCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), 0)
        }

        // Top Bar (Clean Light Header)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(4), dp(2), dp(10))
        }
        val logoIv = ImageView(this).apply {
            setImageDrawable(PocketIcons.badgeIcon(this@MainActivity, PocketIcons.Kind.LOGO, "#2563EB", 34))
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { rightMargin = dp(10) }
        }
        headerTitleView = TextView(this).apply {
            text = "浏览"
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val permPill = pillBtn("授权", "#EEF2FF", "#2563EB", "#C7D2FE") {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:$packageName")
                    )
                )
            }
        }
        topBar.addView(logoIv)
        topBar.addView(headerTitleView)
        topBar.addView(permPill)

        statusView = TextView(this).apply {
            textSize = 11.5f
            setTextColor(Color.parseColor("#6B7280"))
            setPadding(dp(4), 0, dp(4), dp(10))
        }

        // Sub-header bar (shown when inside a category / folder list)
        subHeaderBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
            setPadding(0, 0, 0, dp(10))
        }
        val backBtn = pillBtn("← 返回浏览", "#FFFFFF", "#111827", "#E5E7EB") {
            navigateBack()
        }
        subHeaderTitle = TextView(this).apply {
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
            setPadding(dp(10), 0, 0, 0)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        subHeaderBar.addView(backBtn)
        subHeaderBar.addView(subHeaderTitle)

        // Search Bar (shown only on Search page)
        searchBarRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
            background = roundBg("#FFFFFF", 16, "#E5E7EB")
            setPadding(dp(14), dp(6), dp(8), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        searchInput = EditText(this).apply {
            hint = "搜索文件名 (如 mp4 / 剪映 / docx)..."
            setHintTextColor(Color.parseColor("#9CA3AF"))
            setTextColor(Color.parseColor("#111827"))
            textSize = 14f
            background = null
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val searchGoBtn = pillBtn("搜索", "#2563EB", "#FFFFFF", null) {
            val q = searchInput.text.toString().trim()
            if (q.isNotEmpty()) {
                runQuery(4, q, "搜索: $q", Page.LIST)
            }
        }
        searchBarRow.addView(searchInput)
        searchBarRow.addView(searchGoBtn)

        shareUrlView = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#1D4ED8"))
            background = roundBg("#EFF6FF", 12, "#BFDBFE")
            setPadding(dp(12), dp(8), dp(12), dp(8))
            visibility = View.GONE
            setOnClickListener {
                val url = WebShareServer.getLocalShareUrl(WebShareServer.DEFAULT_PORT)
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("PocketFS Share", url))
                Toast.makeText(this@MainActivity, "已复制直传链接", Toast.LENGTH_SHORT).show()
            }
        }

        contentContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 0, 0, dp(96))
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
            addView(contentContainer)
        }

        // Contextual Share Dock (appears when files are selected)
        shareDock = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            background = roundBg("#FFFFFF", 16, "#E5E7EB")
            setPadding(dp(8), dp(8), dp(8), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(82) }
        }
        val dockActions = listOf(
            "电脑" to { sendSelectedToPc() },
            "快传" to { handleSecurePeerSend() },
            "热点码" to { handleHotspotQrShare() },
            "直传" to { handleNfcWifiShare() },
            "蓝牙" to { handleBluetoothSend() }
        )
        for ((idx, pair) in dockActions.withIndex()) {
            val btn = pillBtn(pair.first, "#F3F4F6", "#111827", "#E5E7EB", pair.second).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (idx > 0) leftMargin = dp(6)
                }
            }
            shareDock.addView(btn)
        }

        mainCol.addView(topBar)
        mainCol.addView(statusView)
        mainCol.addView(subHeaderBar)
        mainCol.addView(searchBarRow)
        mainCol.addView(shareUrlView)
        mainCol.addView(scroll)
        mainCol.addView(shareDock)

        // Floating Bottom Pill Navigation + Circular Search Button (like screenshot)
        val bottomNavRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(20), dp(8), dp(20), dp(18))
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM
            )
        }

        val pillCapsule = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundBg("#FFFFFF", 30, "#E5E7EB")
            elevation = dp(6).toFloat()
            setPadding(dp(6), dp(5), dp(6), dp(5))
        }

        navHomePill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(22), dp(10), dp(22), dp(10))
            setOnClickListener { showConnectHub() }
        }
        val homeIv = ImageView(this).apply {
            setImageDrawable(PocketIcons.outlineIcon(this@MainActivity, PocketIcons.Kind.PHONE, "#2563EB", 18))
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { rightMargin = dp(6) }
        }
        navHomeLabel = TextView(this).apply {
            text = "设备与连接"
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#2563EB"))
        }
        navHomePill.addView(homeIv)
        navHomePill.addView(navHomeLabel)

        navFilesPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(26), dp(10), dp(26), dp(10))
            setOnClickListener { showBrowseHub() }
        }
        val filesIv = ImageView(this).apply {
            setImageDrawable(PocketIcons.outlineIcon(this@MainActivity, PocketIcons.Kind.NAV_BROWSE, "#374151", 18))
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { rightMargin = dp(6) }
        }
        navFilesLabel = TextView(this).apply {
            text = "文件"
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#374151"))
        }
        navFilesPill.addView(filesIv)
        navFilesPill.addView(navFilesLabel)

        pillCapsule.addView(navHomePill)
        pillCapsule.addView(navFilesPill)
        bottomNavRow.addView(pillCapsule)

        frameRoot.addView(mainCol)
        frameRoot.addView(bottomNavRow)
        setContentView(frameRoot)

        requestRuntimePermissions()
        startPeerReceiveService()
        val initialDir = intent?.getStringExtra(EXTRA_OPEN_DIR)
        if (!initialDir.isNullOrBlank()) {
            openInboxFolder(initialDir)
        } else {
            showConnectHub()
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when (currentPage) {
                    Page.LIST -> navigateBack()
                    Page.FILES -> showConnectHub()
                    Page.HOME -> {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                        isEnabled = true
                    }
                }
            }
        })
    }

    private fun updateBottomNavStyle() {
        val activeBg = roundBg("#2563EB", 24, null)
        val homeActive = currentPage == Page.HOME
        navHomePill.background = if (homeActive) activeBg else null
        navHomeLabel.setTextColor(Color.parseColor(if (homeActive) "#FFFFFF" else "#4B5563"))

        val filesActive = currentPage == Page.FILES || currentPage == Page.LIST
        navFilesPill.background = if (filesActive) activeBg else null
        navFilesLabel.setTextColor(Color.parseColor(if (filesActive) "#FFFFFF" else "#4B5563"))
    }

    private fun showBrowseHub() {
        currentPage = Page.FILES
        dirStack.clear()
        selectedFiles.clear()
        headerTitleView.text = "文件"
        subHeaderBar.visibility = View.GONE
        searchBarRow.visibility = View.VISIBLE
        shareDock.visibility = View.GONE
        updateBottomNavStyle()

        contentContainer.removeAllViews()

        // 0. 「最近文件」快捷入口卡片
        val recentCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        recentCard.addView(
            buildMenuRow(
                label = "最近文件",
                drawable = PocketIcons.badgeIcon(this, PocketIcons.Kind.NAV_RECENT, "#2563EB", 30),
                onClick = { runQuery(3, "recent", "最近文件", Page.LIST) }
            )
        )
        contentContainer.addView(recentCard)

        // 1. 2x3 Category Grid
        val categories = listOf(
            Triple("文档", "docs", PocketIcons.Kind.DOC to "#F59E0B"),
            Triple("图片", "images", PocketIcons.Kind.IMAGE to "#7C3AED"),
            Triple("视频", "videos", PocketIcons.Kind.VIDEO to "#6366F1"),
            Triple("音乐", "audio", PocketIcons.Kind.AUDIO to "#EF4444"),
            Triple("压缩包", "archives", PocketIcons.Kind.ZIP to "#3B82F6"),
            Triple("安装包", "apks", PocketIcons.Kind.APK to "#22C55E")
        )
        for (rowIdx in categories.indices step 2) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(10) }
            }
            for (colOffset in 0..1) {
                val (label, key, iconSpec) = categories[rowIdx + colOffset]
                val card = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = roundBg("#FFFFFF", 18, "#E5E7EB")
                    setPadding(dp(14), dp(14), dp(14), dp(14))
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                        if (colOffset == 1) leftMargin = dp(10)
                    }
                    setOnClickListener { runQuery(1, key, label, Page.LIST) }
                }
                val iv = ImageView(this).apply {
                    setImageDrawable(PocketIcons.badgeIcon(this@MainActivity, iconSpec.first, iconSpec.second, 34))
                    layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { rightMargin = dp(12) }
                }
                val tv = TextView(this).apply {
                    text = label
                    textSize = 15f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.parseColor("#111827"))
                }
                card.addView(iv)
                card.addView(tv)
                row.addView(card)
            }
            contentContainer.addView(row)
        }

        // 2. Quick Access Grouped Card
        val quickCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6); bottomMargin = dp(16) }
        }
        val sd = Environment.getExternalStorageDirectory()
        val quickRows = listOf(
            Triple("下载", PocketIcons.Kind.DOWNLOAD) { runQuery(2, "downloads", "下载", Page.LIST) },
            Triple("相机相册", PocketIcons.Kind.GALLERY) { openFolder(File(sd, "DCIM/Camera"), "相机相册", true) },
            Triple("我的手机", PocketIcons.Kind.PHONE) { openFolder(sd, "我的手机", true) }
        )
        quickRows.forEachIndexed { idx, (label, kind, action) ->
            if (idx > 0) quickCard.addView(hairlineDivider())
            quickCard.addView(
                buildMenuRow(
                    label = label,
                    drawable = PocketIcons.outlineIcon(this, kind, "#374151", 22),
                    onClick = action
                )
            )
        }
        contentContainer.addView(quickCard)

        // 3. 「来源」 Section
        val sourceHeader = TextView(this).apply {
            text = "来源"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#6B7280"))
            setPadding(dp(6), 0, 0, dp(8))
        }
        contentContainer.addView(sourceHeader)

        val sourceCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
        }
        val sources = listOf(
            Triple("相机", "camera", PocketIcons.Kind.CAMERA to "#64748B"),
            Triple("截屏录屏", "screenshots", PocketIcons.Kind.SCREENSHOT to "#8B5CF6"),
            Triple("录音机", "recordings", PocketIcons.Kind.RECORDER to "#F43F5E"),
            Triple("QQ", "qq", PocketIcons.Kind.QQ to "#0EA5E9"),
            Triple("微信", "wechat", PocketIcons.Kind.WECHAT to "#10B981")
        )
        sources.forEachIndexed { idx, (label, key, iconSpec) ->
            if (idx > 0) sourceCard.addView(hairlineDivider())
            sourceCard.addView(
                buildMenuRow(
                    label = label,
                    drawable = PocketIcons.badgeIcon(this, iconSpec.first, iconSpec.second, 30),
                    onClick = { runQuery(2, key, label, Page.LIST) }
                )
            )
        }
        contentContainer.addView(sourceCard)
    }

    private fun showConnectHub() {
        currentPage = Page.HOME
        dirStack.clear()
        headerTitleView.text = "设备与连接"
        subHeaderBar.visibility = View.GONE
        searchBarRow.visibility = View.GONE
        shareDock.visibility = View.GONE
        updateBottomNavStyle()

        contentContainer.removeAllViews()

        val edgeLink = EdgeLinkHolder.get(this)
        val hasAllFiles = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
        // Only PCs with a live connection; offline sessions stay hidden (they exist only so
        // a PC can reconnect silently after a short network drop).
        val connected = edgeLink.sessions.list().filter { it.online }

        // 1. 本机服务状态卡片
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            setPadding(dp(16), dp(16), dp(16), dp(16))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        val stHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        stHeader.addView(TextView(this).apply {
            text = "${Build.MODEL} · 无线存储服务"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        stHeader.addView(pillBtn("运行中 :19600", "#ECFDF5", "#059669", "#A7F3D0") {
            startPeerReceiveService()
            EdgeLinkHolder.get(this).startDiscovery(19600)
            Toast.makeText(this, "已刷新无线发现与服务 (:19600 / :27204)", Toast.LENGTH_SHORT).show()
            showConnectHub()
        })
        statusCard.addView(stHeader)
        statusCard.addView(TextView(this).apply {
            text = "EdgeLink v2 ID: ${edgeLink.deviceId}\n文件访问权限: ${if (hasAllFiles) "已授权" else "未授权（点击右上角授权）"}"
            textSize = 12.5f
            setTextColor(Color.parseColor("#6B7280"))
            setPadding(0, dp(8), 0, 0)
        })
        contentContainer.addView(statusCard)

        backgroundGuardCard()?.let { contentContainer.addView(it) }

        // 2. 当前已连接的电脑（已验证电脑自动重连，无需重复输码）
        val pcHeaderRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(6), 0, dp(2), dp(8))
        }
        pcHeaderRow.addView(TextView(this).apply {
            text = "当前已连接的电脑 (${connected.size})"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#6B7280"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        pcHeaderRow.addView(pillBtn("刷新发现", "#EFF6FF", "#2563EB", "#BFDBFE") {
            startPeerReceiveService()
            EdgeLinkHolder.get(this).startDiscovery(19600)
            Toast.makeText(this, "正在广播设备发现信号，请在电脑端点击「刷新连接设备」", Toast.LENGTH_SHORT).show()
            showConnectHub()
        })
        contentContainer.addView(pcHeaderRow)
        val pcCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(14) }
        }
        if (connected.isEmpty()) {
            pcCard.addView(TextView(this).apply {
                text = "暂无电脑连接。在电脑端 PocketFS 点击「连接」后，两端会同时弹出 6 位一次性验证码，双方互相输入并确认后才会建立连接。"
                textSize = 13f
                setTextColor(Color.parseColor("#9CA3AF"))
                setPadding(dp(16), dp(16), dp(16), dp(16))
            })
        } else {
            connected.forEachIndexed { idx, pc ->
                if (idx > 0) pcCard.addView(hairlineDivider())
                pcCard.addView(
                    buildMenuRow(
                        label = "${pc.peerName} (${pc.peerIp}) · 点击断开",
                        drawable = PocketIcons.badgeIcon(this, PocketIcons.Kind.LOGO, "#059669", 30),
                        onClick = {
                            edgeLink.sessions.revoke(pc.sessionId)
                            Toast.makeText(this, "已断开 ${pc.peerName}", Toast.LENGTH_SHORT).show()
                        }
                    )
                )
            }
        }
        contentContainer.addView(pcCard)

        // 4. 多种无线连接与分享方式（独立美化入口）
        contentContainer.addView(TextView(this).apply {
            text = "无线连接与文件传输方式（已选 ${selectedFiles.size} 个文件）"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#6B7280"))
            setPadding(dp(6), 0, 0, dp(8))
        })
        val modeCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
        }
        val modes = listOf(
            Triple("发送到已连接的电脑", PocketIcons.Kind.LOGO to "#2563EB") {
                if (selectedFiles.isEmpty()) {
                    Toast.makeText(this, "请先在「浏览」中勾选要发送的文件；也可以在相册里分享时直接选电脑", Toast.LENGTH_LONG).show()
                } else {
                    sendSelectedToPc()
                }
            },
            Triple("电脑发来的文件保存到：${InboxSettings.dir(this)}", PocketIcons.Kind.DOWNLOAD to "#059669") {
                showInboxDirDialog()
            },
            Triple("临时热点二维码直连", PocketIcons.Kind.IMAGE to "#2563EB") {
                if (selectedFiles.isEmpty()) {
                    Toast.makeText(this, "请先在「浏览」中勾选要分享的文件", Toast.LENGTH_SHORT).show()
                } else {
                    handleHotspotQrShare()
                }
            },
            Triple("NFC / 局域网网页直传", PocketIcons.Kind.LOGO to "#06B6D4") {
                if (selectedFiles.isEmpty()) {
                    Toast.makeText(this, "请先在「浏览」中勾选要分享的文件", Toast.LENGTH_SHORT).show()
                } else {
                    handleNfcWifiShare()
                }
            },
            Triple("手机点对点快传", PocketIcons.Kind.PHONE to "#7C3AED") {
                if (selectedFiles.isEmpty()) {
                    Toast.makeText(this, "请先在「浏览」中勾选要发送的文件", Toast.LENGTH_SHORT).show()
                } else {
                    handleSecurePeerSend()
                }
            },
            Triple("蓝牙 / 附近分享发送", PocketIcons.Kind.AUDIO to "#0EA5E9") {
                if (selectedFiles.isEmpty()) {
                    Toast.makeText(this, "请先在「浏览」中勾选要发送的文件", Toast.LENGTH_SHORT).show()
                } else {
                    handleBluetoothSend()
                }
            },
            Triple("拦截黑名单管理", PocketIcons.Kind.ITEM_FILE to "#EF4444") {
                showBlacklistDialog()
            }
        )
        modes.forEachIndexed { idx, (label, iconSpec, action) ->
            if (idx > 0) modeCard.addView(hairlineDivider())
            modeCard.addView(
                buildMenuRow(
                    label = label,
                    drawable = PocketIcons.badgeIcon(this, iconSpec.first, iconSpec.second, 30),
                    onClick = action
                )
            )
        }
        contentContainer.addView(modeCard)
    }

    private fun hairlineDivider(): View {
        return View(this).apply {
            setBackgroundColor(Color.parseColor("#F1F5F9"))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)).apply {
                leftMargin = dp(56)
            }
        }
    }

    /**
     * OEM systems such as ColorOS freeze apps about 15 s after they leave the screen, even
     * with a foreground service and a wake lock held; a frozen app accepts no connections and
     * a mounted drive on the PC hangs. Only the user can exempt the app, in system settings.
     * Measured on an OPPO PDRM00 (ColorOS, Android 13): OplusHansManager "freeze uid ... scene: LcdOn".
     */
    private fun backgroundGuardCard(): View? {
        val vendor = Build.MANUFACTURER.lowercase()
        val hint = when {
            vendor in setOf("oppo", "oneplus", "realme") ->
                "设置 → 应用 → PocketFS → 耗电管理（或「后台耗电管理」）→ 开启「允许完全后台行为」，并允许自启动"
            vendor in setOf("xiaomi", "redmi", "poco") ->
                "设置 → 应用 → PocketFS → 省电策略 → 选「无限制」，并开启自启动"
            vendor == "vivo" || vendor == "iqoo" ->
                "设置 → 电池 → 后台耗电管理 → PocketFS → 选「允许后台高耗电」"
            vendor == "huawei" || vendor == "honor" ->
                "设置 → 电池 → 启动管理 → PocketFS → 改为手动管理并全部允许"
            else -> return null
        }
        val prefs = getSharedPreferences("pocketfs_ui", MODE_PRIVATE)
        if (prefs.getBoolean("bg_guard_done", false)) return null
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#FFFBEB", 18, "#FDE68A")
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
            addView(TextView(this@MainActivity).apply {
                text = "需要允许后台运行"
                textSize = 15f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#92400E"))
            })
            addView(TextView(this@MainActivity).apply {
                text = "本机系统会在 PocketFS 退到后台十几秒后将其冻结，电脑上的盘符会卡住、" +
                    "新的连接请求也收不到。请在系统设置里放行：\n$hint"
                textSize = 12.5f
                setTextColor(Color.parseColor("#78350F"))
                setPadding(0, dp(6), 0, dp(10))
            })
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(pillBtn("打开应用设置", "#F59E0B", "#FFFFFF", "#F59E0B") {
                    try {
                        startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                                .setData(Uri.parse("package:$packageName"))
                        )
                    } catch (_: Exception) {
                        Toast.makeText(this@MainActivity, "无法打开设置，请手动前往", Toast.LENGTH_SHORT).show()
                    }
                })
                addView(View(this@MainActivity).apply { layoutParams = LinearLayout.LayoutParams(dp(10), 1) })
                addView(pillBtn("我已设置", "#FFFFFF", "#92400E", "#FDE68A") {
                    prefs.edit().putBoolean("bg_guard_done", true).apply()
                    sessionListener()
                })
            })
        }
    }

    private fun buildMenuRow(
        label: String,
        drawable: android.graphics.drawable.Drawable,
        onClick: () -> Unit
    ): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            setOnClickListener { onClick() }

            val iv = ImageView(this@MainActivity).apply {
                setImageDrawable(drawable)
                layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply { rightMargin = dp(14) }
            }
            val tv = TextView(this@MainActivity).apply {
                text = label
                textSize = 15f
                setTextColor(Color.parseColor("#111827"))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            val chevron = TextView(this@MainActivity).apply {
                text = "›"
                textSize = 20f
                setTextColor(Color.parseColor("#9CA3AF"))
            }
            addView(iv)
            addView(tv)
            addView(chevron)
        }
    }

    private fun navigateBack() {
        if (dirStack.size > 1) {
            dirStack.removeAt(dirStack.lastIndex)
            val (prevDir, prevTitle) = dirStack.last()
            openFolder(prevDir, prevTitle, push = false)
        } else {
            showBrowseHub()
        }
    }

    private fun runQuery(kind: Int, arg: String, title: String, page: Page) {
        currentPage = page
        currentListTitle = title
        selectedFiles.clear()
        shareDock.visibility = View.GONE
        headerTitleView.text = title
        subHeaderBar.visibility = View.VISIBLE
        subHeaderTitle.text = title
        searchBarRow.visibility = View.GONE
        updateBottomNavStyle()

        contentContainer.removeAllViews()
        contentContainer.addView(TextView(this).apply {
            text = "正在索引 $title ..."
            textSize = 13f
            setTextColor(Color.parseColor("#6B7280"))
            setPadding(dp(4), dp(12), 0, 0)
        })

        val sd = Environment.getExternalStorageDirectory()
        ioPool.execute {
            val entries = indexer.query(kind, arg)
            val files = entries.map { File(sd, it.relPath) }.filter { it.exists() }
            runOnUiThread { renderFileCards(files) }
        }
    }

    private fun openFolder(dir: File, title: String, push: Boolean) {
        if (push) dirStack.add(dir to title)
        currentPage = Page.LIST
        currentDir = dir
        currentListTitle = title
        selectedFiles.clear()
        shareDock.visibility = View.GONE
        headerTitleView.text = title
        subHeaderBar.visibility = View.VISIBLE
        subHeaderTitle.text = title
        searchBarRow.visibility = View.GONE
        updateBottomNavStyle()

        val children = (dir.listFiles()?.toList() ?: emptyList())
            .filter { !it.name.startsWith(".pending_") }
            .sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase() }))
        renderFileCards(children)
    }

    private fun renderFileCards(files: List<File>) {
        contentContainer.removeAllViews()
        if (files.isEmpty()) {
            contentContainer.addView(TextView(this).apply {
                text = "当前分区暂无文件"
                textSize = 14f
                setTextColor(Color.parseColor("#9CA3AF"))
                setPadding(dp(6), dp(16), 0, 0)
            })
            return
        }

        for (f in files) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = roundBg("#FFFFFF", 16, "#E5E7EB")
                setPadding(dp(12), dp(11), dp(12), dp(11))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(8) }
            }

            if (f.isDirectory) {
                val iv = ImageView(this).apply {
                    setImageDrawable(PocketIcons.badgeIcon(this@MainActivity, PocketIcons.Kind.ITEM_DIR, "#3B82F6", 34))
                    layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { rightMargin = dp(12) }
                }
                val tv = TextView(this).apply {
                    text = f.name
                    textSize = 14.5f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.parseColor("#111827"))
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                val arrow = TextView(this).apply {
                    text = "›"
                    textSize = 20f
                    setTextColor(Color.parseColor("#9CA3AF"))
                }
                card.addView(iv)
                card.addView(tv)
                card.addView(arrow)
                card.setOnClickListener { openFolder(f, f.name, true) }
            } else {
                val (kind, bgHex) = fileIconSpec(f.extension)
                val isVisualMedia = kind == PocketIcons.Kind.IMAGE || kind == PocketIcons.Kind.VIDEO
                val ivSize = if (isVisualMedia) dp(44) else dp(34)
                val iv = ImageView(this).apply {
                    scaleType = if (isVisualMedia) ImageView.ScaleType.CENTER_CROP else ImageView.ScaleType.FIT_CENTER
                    setImageDrawable(PocketIcons.badgeIcon(this@MainActivity, kind, bgHex, if (isVisualMedia) 44 else 34))
                    layoutParams = LinearLayout.LayoutParams(ivSize, ivSize).apply { rightMargin = dp(12) }
                    if (isVisualMedia) {
                        clipToOutline = true
                        background = roundBg("#F1F5F9", 10, null)
                    }
                }
                if (isVisualMedia) {
                    val pathKey = f.absolutePath
                    iv.tag = pathKey
                    val cached = thumbCache.get(pathKey)
                    if (cached != null) {
                        iv.setImageBitmap(cached)
                    } else {
                        ioPool.execute {
                            val bmp = loadMediaThumbnail(f, kind == PocketIcons.Kind.VIDEO)
                            if (bmp != null) {
                                thumbCache.put(pathKey, bmp)
                                runOnUiThread {
                                    if (iv.tag == pathKey) {
                                        iv.setImageBitmap(bmp)
                                    }
                                }
                            }
                        }
                    }
                }
                val infoCol = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                val sizeStr = if (f.length() >= 1048576) {
                    String.format("%.2f MB", f.length() / 1048576.0)
                } else {
                    String.format("%.1f KB", f.length() / 1024.0)
                }
                infoCol.addView(TextView(this).apply {
                    text = f.name
                    textSize = 14f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.parseColor("#111827"))
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.MIDDLE
                })
                infoCol.addView(TextView(this).apply {
                    text = sizeStr
                    textSize = 11.5f
                    setTextColor(Color.parseColor("#6B7280"))
                })
                val cb = CheckBox(this).apply {
                    isChecked = selectedFiles.contains(f)
                    setOnCheckedChangeListener { _, checked ->
                        if (checked) selectedFiles.add(f) else selectedFiles.remove(f)
                        shareDock.visibility = if (selectedFiles.isEmpty()) View.GONE else View.VISIBLE
                    }
                }
                card.addView(iv)
                card.addView(infoCol)
                card.addView(cb)
                card.setOnClickListener { cb.isChecked = !cb.isChecked }
            }
            contentContainer.addView(card)
        }
    }

    private fun loadMediaThumbnail(file: File, isVideo: Boolean): Bitmap? {
        return try {
            if (isVideo) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        ThumbnailUtils.createVideoThumbnail(file, Size(160, 160), null)
                    } catch (_: Exception) {
                        null
                    }
                } else {
                    @Suppress("DEPRECATION")
                    ThumbnailUtils.createVideoThumbnail(
                        file.absolutePath,
                        MediaStore.Images.Thumbnails.MINI_KIND
                    )
                } ?: run {
                    val mmr = MediaMetadataRetriever()
                    try {
                        mmr.setDataSource(file.absolutePath)
                        mmr.getFrameAtTime(0)?.let { frame ->
                            Bitmap.createScaledBitmap(frame, 160, 160, true)
                        }
                    } finally {
                        mmr.release()
                    }
                }
            } else {
                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeFile(file.absolutePath, opts)
                if (opts.outWidth <= 0 || opts.outHeight <= 0) return null
                var sample = 1
                while (opts.outWidth / sample > 240 || opts.outHeight / sample > 240) {
                    sample *= 2
                }
                BitmapFactory.decodeFile(
                    file.absolutePath,
                    BitmapFactory.Options().apply { inSampleSize = sample }
                )
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun fileIconSpec(ext: String): Pair<PocketIcons.Kind, String> {
        return when (ext.lowercase()) {
            "jpg", "jpeg", "png", "webp", "gif", "heic" -> PocketIcons.Kind.IMAGE to "#7C3AED"
            "mp4", "mkv", "mov", "avi" -> PocketIcons.Kind.VIDEO to "#6366F1"
            "mp3", "flac", "wav", "aac", "m4a" -> PocketIcons.Kind.AUDIO to "#EF4444"
            "zip", "rar", "7z", "tar", "gz" -> PocketIcons.Kind.ZIP to "#3B82F6"
            "apk" -> PocketIcons.Kind.APK to "#22C55E"
            else -> PocketIcons.Kind.DOC to "#F59E0B"
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val openDir = intent.getStringExtra(EXTRA_OPEN_DIR)
        if (!openDir.isNullOrBlank()) {
            openInboxFolder(openDir)
        }
    }

    private fun openInboxFolder(relDir: String) {
        if (!TransferNotify.openSystemFolder(this, relDir)) {
            val sd = Environment.getExternalStorageDirectory()
            val target = File(sd, relDir)
            if (target.exists() && target.isDirectory) {
                dirStack.clear()
                openFolder(target, target.name.ifEmpty { relDir }, true)
                Toast.makeText(this, "已打开接收目录: $relDir", Toast.LENGTH_SHORT).show()
            } else {
                showBrowseHub()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        Popups.setForeground(this)
        // Restart services if they auto-stopped while idle in the background.
        startPeerReceiveService()
        EdgeLinkHolder.get(this).sessions.listeners.add(sessionListener)
        // Sessions may have changed while paused (e.g. under the verification popup).
        sessionListener()
        // If a pairing request arrived while we were in the background, show it now.
        HandshakeRegistry.active()?.let { req ->
            startActivity(
                Intent(this, PairVerifyActivity::class.java)
                    .putExtra(PairVerifyActivity.EXTRA_ID, req.id)
            )
        }
    }

    override fun onPause() {
        Popups.clearForeground(this)
        EdgeLinkHolder.get(this).sessions.listeners.remove(sessionListener)
        super.onPause()
    }

    private fun startPeerReceiveService() {
        val svc = Intent(this, PeerReceiveService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc)
        } else {
            startService(svc)
        }
        val fsSvc = Intent(this, PocketFsService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(fsSvc)
        } else {
            startService(fsSvc)
        }
    }

    private fun showInfoBanner(msg: String) {
        shareUrlView.text = msg
        shareUrlView.visibility = View.VISIBLE
    }

    private fun handleSecurePeerSend() {
        val files = selectedFiles.toList()
        if (files.isEmpty()) return
        Toast.makeText(this, "正在搜索附近 PocketFS 设备...", Toast.LENGTH_SHORT).show()
        ioPool.execute {
            val peers = PeerTransfer.discoverPeers(this)
            runOnUiThread {
                if (peers.isEmpty()) {
                    val ipInput = EditText(this).apply { hint = "输入对方 IP (如 192.168.137.185)" }
                    AlertDialog.Builder(this)
                        .setTitle("未自动发现对端")
                        .setMessage("可手动输入已安装 PocketFS 的对方手机 IP：")
                        .setView(ipInput)
                        .setPositiveButton("发送") { _, _ ->
                            val ip = ipInput.text.toString().trim()
                            if (ip.isNotEmpty()) sendFilesSequentially(ip, PeerTransfer.TRANSFER_PORT, files)
                        }
                        .setNegativeButton("取消", null)
                        .show()
                } else {
                    val labels = peers.map { "${it.name} (${it.ip})" }.toTypedArray()
                    AlertDialog.Builder(this)
                        .setTitle("选择接收手机 (将触发指纹确认)")
                        .setItems(labels) { _, which ->
                            val target = peers[which]
                            sendFilesSequentially(target.ip, target.port, files)
                        }
                        .show()
                }
            }
        }
    }

    private fun sendFilesSequentially(ip: String, port: Int, files: List<File>) {
        showInfoBanner("正在等待对方确认接收 ($ip:$port)...")
        ioPool.execute {
            val results = mutableListOf<String>()
            for (f in files) {
                val r = PeerTransfer.sendFileToPeer(this, ip, port, f)
                results.add("${f.name}: ${r.message}")
            }
            runOnUiThread {
                val msg = results.joinToString("\n")
                showInfoBanner(msg)
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun showBlacklistDialog() {
        val list = BlacklistStore.listBlocked(this)
        if (list.isEmpty()) {
            AlertDialog.Builder(this)
                .setTitle("黑名单")
                .setMessage("当前黑名单为空。")
                .setPositiveButton("确定", null)
                .show()
            return
        }
        val items = list.map { "${it.peerName} (${it.peerId})" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("黑名单 (点击移除)")
            .setItems(items) { _, which ->
                val target = list[which]
                BlacklistStore.unblockPeer(this, target.peerId)
                Toast.makeText(this, "已移出黑名单: ${target.peerName}", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun requestRuntimePermissions() {
        val perms = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms.add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            // Without this, connection-verification and file-offer popups cannot be shown.
            perms.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        val missing = perms.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), 100)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            if (!pm.isIgnoringBatteryOptimizations(packageName)) {
                try {
                    startActivity(
                        Intent(
                            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:$packageName")
                        )
                    )
                } catch (_: Exception) {
                }
            }
        }
    }

    /** Sends the files ticked in the browser to a connected PC (same flow as the share sheet). */
    private fun sendSelectedToPc() {
        val files = selectedFiles.filter { it.isFile }
        if (files.isEmpty()) {
            Toast.makeText(this, "请先勾选要发送的文件（不支持文件夹）", Toast.LENGTH_SHORT).show()
            return
        }
        startActivity(
            Intent(this, ShareReceiverActivity::class.java)
                .putStringArrayListExtra(ShareReceiverActivity.EXTRA_PATHS, ArrayList(files.map { it.absolutePath }))
        )
    }

    private fun showInboxDirDialog() {
        val choices = arrayOf("Download", "Download/PocketFS", "Pictures/PocketFS", "DCIM/PocketFS", "自定义...")
        AlertDialog.Builder(this)
            .setTitle("电脑发来的文件保存到（当前：${InboxSettings.dir(this)}）")
            .setItems(choices) { _, which ->
                if (which < choices.size - 1) {
                    InboxSettings.set(this, choices[which])
                    sessionListener()
                } else {
                    val input = EditText(this).apply {
                        setText(InboxSettings.dir(this@MainActivity))
                        hint = "相对于内部存储，例如 Documents/来自电脑"
                    }
                    AlertDialog.Builder(this)
                        .setTitle("自定义保存位置")
                        .setView(input)
                        .setPositiveButton("保存") { _, _ ->
                            InboxSettings.set(this, input.text.toString())
                            sessionListener()
                        }
                        .setNegativeButton("取消", null)
                        .show()
                }
            }
            .show()
    }

    private fun handleHotspotQrShare() {
        val files = selectedFiles.toList()
        if (files.isEmpty()) return
        showInfoBanner("正在创建本地临时热点 (不消耗手机流量)...")
        LocalHotspotManager.start(
            this,
            onStarted = { info ->
                WebShareServer.onStatusCallback = { msg ->
                    runOnUiThread {
                        showInfoBanner(msg)
                        Toast.makeText(this@MainActivity, msg, Toast.LENGTH_SHORT).show()
                    }
                }
                WebShareServer.setSharedFiles(files)
                WebShareServer.start(WebShareServer.DEFAULT_PORT)
                val url = "http://${info.hostIp}:${WebShareServer.DEFAULT_PORT}/"
                val pin = WebShareServer.sessionPin
                NfcNdefHceService.currentShareUrl = url
                showInfoBanner("临时热点已开启: ${info.ssid} | 6位安全码: $pin\n接收页: $url")
                showHotspotQrDialog(info, url, pin)
            },
            onError = { err ->
                showInfoBanner(err)
                Toast.makeText(this, err, Toast.LENGTH_LONG).show()
            }
        )
    }

    private fun showHotspotQrDialog(info: HotspotInfo, url: String, pin: String) {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F5F6FA"))
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        val pinCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg("#EFF6FF", 16, "#BFDBFE")
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        pinCard.addView(TextView(this).apply {
            text = "6 位安全验证码: $pin"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#1D4ED8"))
        })
        pinCard.addView(TextView(this).apply {
            text = "临时热点: ${info.ssid}\n密码: ${info.password}\n接收地址: $url"
            textSize = 12.5f
            setTextColor(Color.parseColor("#1E3A8A"))
            setPadding(0, dp(6), 0, 0)
        })
        root.addView(pinCard)

        fun qrCard(stepTitle: String, qrContent: String): LinearLayout {
            return LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                background = roundBg("#FFFFFF", 16, "#E5E7EB")
                setPadding(dp(14), dp(12), dp(14), dp(14))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(10) }
                addView(TextView(this@MainActivity).apply {
                    text = stepTitle
                    textSize = 13.5f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.parseColor("#111827"))
                    setPadding(0, 0, 0, dp(8))
                })
                addView(ImageView(this@MainActivity).apply {
                    setImageBitmap(QrCodeHelper.generateQrBitmap(qrContent, 420))
                    adjustViewBounds = true
                    layoutParams = LinearLayout.LayoutParams(dp(200), dp(200))
                })
            }
        }

        root.addView(qrCard("第 1 步：扫码连接临时热点", QrCodeHelper.wifiPayload(info.ssid, info.password)))
        root.addView(qrCard("第 2 步：扫码打开接收页面", url))

        val scroll = ScrollView(this).apply { addView(root) }
        AlertDialog.Builder(this)
            .setTitle("热点二维码极速直连")
            .setView(scroll)
            .setPositiveButton("保持开启", null)
            .setNegativeButton("结束分享并关闭热点") { _, _ ->
                WebShareServer.stop()
                LocalHotspotManager.stop()
                showInfoBanner("分享已结束，临时热点已关闭。")
            }
            .show()
    }

    private fun handleBluetoothSend() {
        val files = selectedFiles.toList()
        if (files.isEmpty()) {
            Toast.makeText(this, "请先勾选要发送的文件", Toast.LENGTH_SHORT).show()
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.BLUETOOTH_CONNECT), 101)
            Toast.makeText(this, "请授予蓝牙权限后重试", Toast.LENGTH_SHORT).show()
            return
        }
        if (!BluetoothShareHelper.isBluetoothEnabled(this)) {
            try {
                startActivity(BluetoothShareHelper.requestEnableBluetoothIntent())
            } catch (_: Exception) {
            }
            Toast.makeText(this, "请先开启蓝牙，再点击蓝牙发送", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            BluetoothShareHelper.sendViaBluetooth(this, files)
        } catch (e: Exception) {
            Toast.makeText(this, "蓝牙发送调起失败: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun handleNfcWifiShare() {
        val files = selectedFiles.toList()
        if (files.isEmpty()) return
        WebShareServer.onStatusCallback = { msg ->
            runOnUiThread {
                showInfoBanner(msg)
                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_SHORT).show()
            }
        }
        WebShareServer.setSharedFiles(files)
        WebShareServer.start(WebShareServer.DEFAULT_PORT)
        val url = WebShareServer.getLocalShareUrl(WebShareServer.DEFAULT_PORT)
        val pin = WebShareServer.sessionPin
        NfcNdefHceService.currentShareUrl = url
        showInfoBanner("NFC/Wi-Fi直传已开启 | 安全码: $pin | $url")

        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setBackgroundColor(Color.parseColor("#F5F6FA"))
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            background = roundBg("#FFFFFF", 18, "#E5E7EB")
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        card.addView(TextView(this).apply {
            text = "安全验证码: $pin"
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#2563EB"))
        })
        card.addView(TextView(this).apply {
            text = "已共享 ${files.size} 个文件 · 同局域网浏览器或碰一碰 NFC 打开\n$url"
            textSize = 12.5f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#4B5563"))
            setPadding(0, dp(6), 0, dp(12))
        })
        card.addView(ImageView(this).apply {
            setImageBitmap(QrCodeHelper.generateQrBitmap(url, 420))
            adjustViewBounds = true
            layoutParams = LinearLayout.LayoutParams(dp(200), dp(200))
        })
        box.addView(card)

        AlertDialog.Builder(this)
            .setTitle("NFC / 局域网网页直传")
            .setView(box)
            .setPositiveButton("复制链接") { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("PocketFS Share", url))
                Toast.makeText(this, "已复制直传链接", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("结束分享") { _, _ ->
                WebShareServer.stop()
                showInfoBanner("网页直传已结束。")
            }
            .show()
    }

    private fun refreshStatus(extra: String?) {
        val hasAllFiles = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
        val connectedCount = EdgeLinkHolder.get(this).sessions.list().count { it.online }
        statusView.text = buildString {
            append("${Build.MODEL} · 无线挂载 :19600 运行中 · 已连接电脑 $connectedCount 台 · ")
            append(if (hasAllFiles) "文件权限已开启" else "请点击右上角「授权」")
            if (extra != null) append("\n$extra")
        }
    }

    companion object {
        const val EXTRA_OPEN_DIR = "com.pocketfs.agent.extra.OPEN_DIR"
    }
}
