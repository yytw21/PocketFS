package com.pocketfs.agent

object Protocol {
    val MAGIC = byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 'F'.code.toByte(), 'S'.code.toByte())

    const val OP_PING: Byte = 0x01
    const val OP_STAT: Byte = 0x02
    const val OP_LIST: Byte = 0x03
    const val OP_READ: Byte = 0x04
    const val OP_WRITE: Byte = 0x05
    const val OP_CREATE: Byte = 0x06
    const val OP_TRUNCATE: Byte = 0x07
    const val OP_DELETE: Byte = 0x08
    const val OP_RENAME: Byte = 0x09
    const val OP_STATFS: Byte = 0x0A
    const val OP_QUERY: Byte = 0x0B
    const val OP_THUMB: Byte = 0x0C
    const val OP_AUTH: Byte = 0x0D
    const val OP_PAIR_INIT: Byte = 0x0E
    const val OP_PAIR_STATUS: Byte = 0x0F
    const val OP_COMMIT_CLOSE: Byte = 0x10
    const val OP_FLUSH: Byte = 0x11

    const val STATUS_OK: Byte = 0x00
    const val STATUS_ENOENT: Byte = 0x01
    const val STATUS_EACCES: Byte = 0x02
    const val STATUS_EEXIST: Byte = 0x03
    const val STATUS_ENOTDIR: Byte = 0x04
    const val STATUS_EISDIR: Byte = 0x05
    const val STATUS_ENOTEMPTY: Byte = 0x06
    const val STATUS_EIO: Byte = 0x07
    const val STATUS_EINVAL: Byte = 0x08

    const val MAX_PAYLOAD_LEN = 16 * 1024 * 1024
}
