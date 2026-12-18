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
    const val OP_SET_MTIME: Byte = 0x12
    const val OP_HS_HELLO: Byte = 0x20
    const val OP_HS_REVEAL: Byte = 0x21
    const val OP_HS_CONFIRM: Byte = 0x22
    const val OP_RESUME_INIT: Byte = 0x23
    const val OP_RESUME_PROOF: Byte = 0x24
    /** PC polls while its user types the code: 0 waiting, 1 phone confirmed; EACCES = rejected. */
    const val OP_HS_STATUS: Byte = 0x25

    // File transfer between the phone and a verified PC (authenticated sessions only).
    /** PC long-polls (u32 wait ms): returns the JSON of a pending phone-to-PC send, or empty. */
    const val OP_EVENT_WAIT: Byte = 0x30
    /** PC reports the outcome of a send: JSON {id, ok, dir, error}. */
    const val OP_EVENT_ACK: Byte = 0x31
    /** Where files sent from the PC go: JSON {dir}. */
    const val OP_INBOX_INFO: Byte = 0x32
    /** PC finished writing files into the inbox: JSON {from, files}; the phone notifies the user. */
    const val OP_INBOX_DONE: Byte = 0x33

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

    /** Frames accepted before a connection has authenticated (handshake messages only). */
    const val MAX_PREAUTH_PAYLOAD_LEN = 4096

    /** 13-byte header + payload + 16-byte GCM tag. */
    const val MAX_RECORD_LEN = 13 + MAX_PAYLOAD_LEN + 16
}
