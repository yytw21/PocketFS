use std::io::{self, Read, Write};
use crate::secure::CipherState;
use thiserror::Error;

pub const MAGIC: [u8; 4] = *b"PKFS";
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Ping = 0x01,
    Stat = 0x02,
    List = 0x03,
    Read = 0x04,
    Write = 0x05,
    Create = 0x06,
    Truncate = 0x07,
    Delete = 0x08,
    Rename = 0x09,
    StatFs = 0x0A,
    Query = 0x0B,
    Thumb = 0x0C,
    Auth = 0x0D,
    PairInit = 0x0E,
    PairStatus = 0x0F,
    CommitClose = 0x10,
    Flush = 0x11,
    SetMtime = 0x12,
    HsHello = 0x20,
    HsReveal = 0x21,
    HsConfirm = 0x22,
    ResumeInit = 0x23,
    ResumeProof = 0x24,
    /// Handshake progress poll: 0 = waiting, 1 = phone user confirmed; EACCES = rejected.
    HsStatus = 0x25,
    EventWait = 0x30,
    EventAck = 0x31,
    InboxInfo = 0x32,
    InboxDone = 0x33,
}

/// Largest encrypted record: 13-byte header + payload + 16-byte GCM tag.
pub const MAX_RECORD_LEN: usize = 13 + MAX_PAYLOAD_LEN + 16;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok = 0x00,
    Enoent = 0x01,
    Eacces = 0x02,
    Eexist = 0x03,
    Enotdir = 0x04,
    Eisdir = 0x05,
    Enotempty = 0x06,
    Eio = 0x07,
    Einval = 0x08,
}

impl From<u8> for Status {
    fn from(v: u8) -> Self {
        match v {
            0x00 => Status::Ok,
            0x01 => Status::Enoent,
            0x02 => Status::Eacces,
            0x03 => Status::Eexist,
            0x04 => Status::Enotdir,
            0x05 => Status::Eisdir,
            0x06 => Status::Enotempty,
            0x07 => Status::Eio,
            0x08 => Status::Einval,
            _ => Status::Eio,
        }
    }
}

#[derive(Debug, Error)]
pub enum FsError {
    #[error("Not found")]
    NotFound,
    #[error("Permission denied")]
    PermissionDenied,
    #[error("Already exists")]
    AlreadyExists,
    #[error("Not a directory")]
    NotADirectory,
    #[error("Is a directory")]
    IsADirectory,
    #[error("Directory not empty")]
    DirectoryNotEmpty,
    #[error("Invalid argument")]
    InvalidArgument,
    #[error("Remote I/O error")]
    RemoteIo,
    #[error("Transport error: {0}")]
    Transport(#[from] io::Error),
    #[error("Protocol error: {0}")]
    Protocol(String),
}

impl FsError {
    /// Human-readable reason why a connection request to the phone failed.
    pub fn handshake_hint(&self) -> &'static str {
        match self {
            FsError::Transport(e)
                if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) =>
            {
                // The TCP connect worked but nothing answered: the app process is not running
                // code. ColorOS/MIUI freeze backgrounded apps even with a foreground service.
                "手机没有响应：PocketFS 可能被系统后台冻结了。请在手机上打开 PocketFS 后重试，\
                 并在系统设置里为它开启「允许完全后台行为 / 省电策略无限制」"
            }
            FsError::Transport(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                "手机上的 PocketFS 服务没有运行，请在手机上打开 PocketFS"
            }
            FsError::Transport(_) => "无法连接到手机，请确认手机和电脑在同一网络",
            _ => "手机拒绝了连接请求（可能已有其他请求在等待确认，或 30 秒内刚被拒绝）",
        }
    }

    pub fn from_status(status: Status) -> Self {
        match status {
            Status::Ok => unreachable!("Status::Ok is not an error"),
            Status::Enoent => FsError::NotFound,
            Status::Eacces => FsError::PermissionDenied,
            Status::Eexist => FsError::AlreadyExists,
            Status::Enotdir => FsError::NotADirectory,
            Status::Eisdir => FsError::IsADirectory,
            Status::Enotempty => FsError::DirectoryNotEmpty,
            Status::Einval => FsError::InvalidArgument,
            Status::Eio => FsError::RemoteIo,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StatInfo {
    pub exists: bool,
    pub is_dir: bool,
    pub readonly: bool,
    pub size: u64,
    pub mtime_ms: u64,
    pub ctime_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub readonly: bool,
    pub size: u64,
    pub mtime_ms: u64,
}

#[derive(Debug, Clone)]
pub struct QueryEntry {
    pub rel_path: String,
    pub name: String,
    pub is_dir: bool,
    pub readonly: bool,
    pub size: u64,
    pub mtime_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct StatFsInfo {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
}

pub fn write_frame<W: Write>(
    w: &mut W,
    op: Op,
    req_id: u32,
    payload: &[u8],
) -> Result<(), FsError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(FsError::InvalidArgument);
    }
    let mut header = [0u8; 13];
    header[0..4].copy_from_slice(&MAGIC);
    header[4] = op as u8;
    header[5..9].copy_from_slice(&req_id.to_le_bytes());
    header[9..13].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&header)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    w.flush()?;
    Ok(())
}

fn build_plain_frame(op: u8, req_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(13 + payload.len());
    buf.extend_from_slice(&MAGIC);
    buf.push(op);
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Encrypted request: [u32 LE record_len][AES-GCM(header || payload)].
pub fn write_frame_secure<W: Write>(
    w: &mut W,
    cs: &mut CipherState,
    op: Op,
    req_id: u32,
    payload: &[u8],
) -> Result<(), FsError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(FsError::InvalidArgument);
    }
    let ct = cs.seal(&build_plain_frame(op as u8, req_id, payload));
    w.write_all(&(ct.len() as u32).to_le_bytes())?;
    w.write_all(&ct)?;
    w.flush()?;
    Ok(())
}

pub fn read_frame_secure<R: Read>(
    r: &mut R,
    cs: &mut CipherState,
) -> Result<(Status, u32, Vec<u8>), FsError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if !(13 + 16..=MAX_RECORD_LEN).contains(&len) {
        return Err(FsError::Protocol("Bad encrypted record length".into()));
    }
    let mut ct = vec![0u8; len];
    r.read_exact(&mut ct)?;
    let plain = cs
        .open(&ct)
        .ok_or_else(|| FsError::Protocol("Decryption failed (tampered or out-of-order)".into()))?;
    let mut cur = io::Cursor::new(plain);
    read_frame(&mut cur)
}

pub fn read_frame<R: Read>(r: &mut R) -> Result<(Status, u32, Vec<u8>), FsError> {
    let mut header = [0u8; 13];
    r.read_exact(&mut header)?;
    if header[0..4] != MAGIC {
        return Err(FsError::Protocol("Invalid magic".into()));
    }
    let status = Status::from(header[4]);
    let req_id = u32::from_le_bytes([header[5], header[6], header[7], header[8]]);
    let payload_len = u32::from_le_bytes([header[9], header[10], header[11], header[12]]) as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(FsError::Protocol("Payload too large".into()));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok((status, req_id, payload))
}

pub fn push_str(buf: &mut Vec<u8>, s: &str) -> Result<(), FsError> {
    let bytes = s.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(FsError::InvalidArgument);
    }
    buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Reads a u16-length-prefixed UTF-8 string at `*off`.
pub fn take_str(data: &[u8], off: &mut usize) -> Result<String, FsError> {
    let len_bytes = take_bytes(data, off, 2)?;
    let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let bytes = take_bytes(data, off, len)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| FsError::Protocol("Invalid UTF-8".into()))
}

pub fn take_bytes<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], FsError> {
    if *off + n > data.len() {
        return Err(FsError::Protocol("Truncated payload".into()));
    }
    let s = &data[*off..*off + n];
    *off += n;
    Ok(s)
}

pub fn take_array<const N: usize>(data: &[u8], off: &mut usize) -> Result<[u8; N], FsError> {
    let mut out = [0u8; N];
    out.copy_from_slice(take_bytes(data, off, N)?);
    Ok(out)
}

pub fn decode_stat(data: &[u8]) -> Result<StatInfo, FsError> {
    if data.len() < 28 {
        return Err(FsError::Protocol("Short stat payload".into()));
    }
    Ok(StatInfo {
        exists: data[0] != 0,
        is_dir: data[1] != 0,
        readonly: data[2] != 0,
        size: u64::from_le_bytes(data[4..12].try_into().unwrap()),
        mtime_ms: u64::from_le_bytes(data[12..20].try_into().unwrap()),
        ctime_ms: u64::from_le_bytes(data[20..28].try_into().unwrap()),
    })
}

pub fn decode_list(data: &[u8]) -> Result<Vec<DirEntry>, FsError> {
    if data.len() < 4 {
        return Err(FsError::Protocol("Short list payload".into()));
    }
    let count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let mut off = 4usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 2 > data.len() {
            return Err(FsError::Protocol("Truncated list entry name len".into()));
        }
        let name_len = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if off + name_len + 18 > data.len() {
            return Err(FsError::Protocol("Truncated list entry body".into()));
        }
        let name = String::from_utf8(data[off..off + name_len].to_vec())
            .map_err(|_| FsError::Protocol("Invalid UTF-8 filename".into()))?;
        off += name_len;
        let is_dir = data[off] != 0;
        let readonly = data[off + 1] != 0;
        off += 2;
        let size = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        off += 8;
        let mtime_ms = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        off += 8;
        entries.push(DirEntry {
            name,
            is_dir,
            readonly,
            size,
            mtime_ms,
        });
    }
    Ok(entries)
}

pub fn decode_statfs(data: &[u8]) -> Result<StatFsInfo, FsError> {
    if data.len() < 24 {
        return Err(FsError::Protocol("Short statfs payload".into()));
    }
    Ok(StatFsInfo {
        total_bytes: u64::from_le_bytes(data[0..8].try_into().unwrap()),
        free_bytes: u64::from_le_bytes(data[8..16].try_into().unwrap()),
        avail_bytes: u64::from_le_bytes(data[16..24].try_into().unwrap()),
    })
}

pub fn decode_query(data: &[u8]) -> Result<Vec<QueryEntry>, FsError> {
    if data.len() < 4 {
        return Err(FsError::Protocol("Short query payload".into()));
    }
    let count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let mut off = 4usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 2 > data.len() {
            return Err(FsError::Protocol("Truncated query rel_path len".into()));
        }
        let rel_len = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if off + rel_len + 2 > data.len() {
            return Err(FsError::Protocol("Truncated query rel_path".into()));
        }
        let rel_path = String::from_utf8(data[off..off + rel_len].to_vec())
            .map_err(|_| FsError::Protocol("Invalid UTF-8 rel_path".into()))?;
        off += rel_len;

        if off + 2 > data.len() {
            return Err(FsError::Protocol("Truncated query name len".into()));
        }
        let name_len = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if off + name_len + 18 > data.len() {
            return Err(FsError::Protocol("Truncated query entry body".into()));
        }
        let name = String::from_utf8(data[off..off + name_len].to_vec())
            .map_err(|_| FsError::Protocol("Invalid UTF-8 filename".into()))?;
        off += name_len;
        let is_dir = data[off] != 0;
        let readonly = data[off + 1] != 0;
        off += 2;
        let size = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        off += 8;
        let mtime_ms = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        off += 8;
        entries.push(QueryEntry {
            rel_path,
            name,
            is_dir,
            readonly,
            size,
            mtime_ms,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_frame_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, Op::Stat, 42, b"abc").unwrap();
        // Responses reuse the op byte as status; a request echoed back decodes as status 0x02.
        let (st, id, payload) = read_frame(&mut io::Cursor::new(buf)).unwrap();
        assert_eq!(st, Status::Eacces);
        assert_eq!(id, 42);
        assert_eq!(payload, b"abc");
    }

    #[test]
    fn secure_frame_roundtrip_and_tamper() {
        let mut tx = CipherState::new(&[1u8; 32]);
        let mut rx = CipherState::new(&[1u8; 32]);
        let mut buf = Vec::new();
        write_frame_secure(&mut buf, &mut tx, Op::Ping, 7, b"xyz").unwrap();
        let (_, id, payload) = read_frame_secure(&mut io::Cursor::new(buf.clone()), &mut rx).unwrap();
        assert_eq!(id, 7);
        assert_eq!(payload, b"xyz");
        let mut rx2 = CipherState::new(&[1u8; 32]);
        let last = buf.len() - 1;
        buf[last] ^= 0x55;
        assert!(read_frame_secure(&mut io::Cursor::new(buf), &mut rx2).is_err());
    }

    #[test]
    fn decode_list_rejects_truncation() {
        let mut data = 1u32.to_le_bytes().to_vec();
        data.extend_from_slice(&5u16.to_le_bytes());
        data.extend_from_slice(b"ab");
        assert!(decode_list(&data).is_err());
    }

    #[test]
    fn decode_query_rejects_missing_name_len() {
        let mut data = 1u32.to_le_bytes().to_vec();
        data.extend_from_slice(&1u16.to_le_bytes());
        data.push(b'a');
        assert!(decode_query(&data).is_err());
    }

    #[test]
    fn take_str_bounds() {
        let data = [3u8, 0, b'a'];
        let mut off = 0;
        assert!(take_str(&data, &mut off).is_err());
    }
}
