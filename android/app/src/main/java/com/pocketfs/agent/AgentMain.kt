package com.pocketfs.agent

import java.io.File
import java.util.concurrent.CountDownLatch

/**
 * Headless agent started by the PC over `adb shell app_process`. It has no UI, so it
 * cannot run the dual-code handshake; instead the PC passes a fresh random token on the
 * command line (over the already-authorised adb channel) and every connection must
 * prove knowledge of it. Loopback is NOT trusted on its own: other apps on the phone
 * can connect to 127.0.0.1 too.
 */
object AgentMain {
    @JvmStatic
    fun main(args: Array<String>) {
        var port = 19700
        var root = "/sdcard"
        var bind = "127.0.0.1"
        var label = "Android"
        var token: String? = null

        var i = 0
        while (i < args.size) {
            when (args[i]) {
                "--port" -> if (i + 1 < args.size) port = args[++i].toInt()
                "--root" -> if (i + 1 < args.size) root = args[++i]
                "--bind" -> if (i + 1 < args.size) bind = args[++i]
                "--label" -> if (i + 1 < args.size) label = args[++i]
                "--token" -> if (i + 1 < args.size) token = args[++i]
            }
            i++
        }

        val key = token?.let { runCatching { SecureSession.fromHex(it) }.getOrNull() }
        if (key == null || key.size != 32) {
            System.err.println("POCKETFS_AGENT_ERROR missing or invalid --token")
            System.exit(2)
            return
        }

        val sessions = SessionRegistry()
        sessions.registerFixed("adb", key, "ADB")

        val rootDir = File(root)
        val server = PocketFsServer(bind, port, rootDir, label, context = null, sessions = sessions)
        server.start()
        println("POCKETFS_AGENT_READY port=$port root=${rootDir.absolutePath} bind=$bind")
        System.out.flush()

        val latch = CountDownLatch(1)
        Runtime.getRuntime().addShutdownHook(Thread {
            server.stop()
            latch.countDown()
        })
        latch.await()
    }
}
