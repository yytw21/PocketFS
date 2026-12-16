package com.pocketfs.agent

import java.io.File
import java.util.concurrent.CountDownLatch

object AgentMain {
    @JvmStatic
    fun main(args: Array<String>) {
        var port = 19600
        var root = "/sdcard"
        var bind = "127.0.0.1"
        var label = "Android"

        var i = 0
        while (i < args.size) {
            when (args[i]) {
                "--port" -> if (i + 1 < args.size) port = args[++i].toInt()
                "--root" -> if (i + 1 < args.size) root = args[++i]
                "--bind" -> if (i + 1 < args.size) bind = args[++i]
                "--label" -> if (i + 1 < args.size) label = args[++i]
            }
            i++
        }

        val rootDir = File(root)
        val server = PocketFsServer(bind, port, rootDir, label)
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
