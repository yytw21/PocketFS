use crate::edgelink::compute_auth_tag;
use crate::protocol::{
    decode_list, decode_query, decode_stat, decode_statfs, push_str, read_frame, write_frame,
    DirEntry, FsError, Op, QueryEntry, StatFsInfo, StatInfo, Status,
};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use std::io::{BufReader, BufWriter};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AuthCreds {
    pub pc_id: String,
    pub shared_key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct PairInitResp {
    pub device_id: String,
    pub device_name: String,
    pub phone_pubkey: [u8; 32],
    pub status: u8, // 0 = pending, 1 = approved, 2 = rejected
}

pub type ReconnectHook = Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>;

struct PooledConn {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
}

impl PooledConn {
    fn connect(addr: SocketAddr, auth: Option<&AuthCreds>, req_id_gen: &AtomicU32) -> Result<Self, FsError> {
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let reader_stream = stream.try_clone()?;
        let mut conn = Self {
            reader: BufReader::with_capacity(64 * 1024, reader_stream),
            writer: BufWriter::with_capacity(64 * 1024, stream),
        };
        if let Some(creds) = auth {
            let mut nonce = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut nonce);
            let tag = compute_auth_tag(&creds.shared_key, &nonce, &creds.pc_id);
            let mut payload = Vec::with_capacity(2 + creds.pc_id.len() + 12 + 32);
            push_str(&mut payload, &creds.pc_id)?;
            payload.extend_from_slice(&nonce);
            payload.extend_from_slice(&tag);
            let req_id = req_id_gen.fetch_add(1, Ordering::Relaxed);
            write_frame(&mut conn.writer, Op::Auth, req_id, &payload)?;
            let (status, resp_id, _) = read_frame(&mut conn.reader)?;
            if resp_id != req_id {
                return Err(FsError::Protocol("Auth req_id mismatch".into()));
            }
            if status != Status::Ok {
                return Err(FsError::from_status(status));
            }
        }
        Ok(conn)
    }
}

pub struct PocketFsClient {
    addr: RwLock<SocketAddr>,
    auth: RwLock<Option<AuthCreds>>,
    reconnect_hook: RwLock<Option<ReconnectHook>>,
    reconnecting: AtomicBool,
    pool: Mutex<Vec<PooledConn>>,
    max_pool: usize,
    next_id: AtomicU32,
    bytes_read_remote: AtomicU64,
    bytes_written_remote: AtomicU64,
}

impl PocketFsClient {
    pub fn new(addr: SocketAddr, max_pool: usize) -> Self {
        Self {
            addr: RwLock::new(addr),
            auth: RwLock::new(None),
            reconnect_hook: RwLock::new(None),
            reconnecting: AtomicBool::new(false),
            pool: Mutex::new(Vec::with_capacity(max_pool)),
            max_pool: max_pool.max(1),
            next_id: AtomicU32::new(1),
            bytes_read_remote: AtomicU64::new(0),
            bytes_written_remote: AtomicU64::new(0),
        }
    }

    pub fn with_auth(addr: SocketAddr, max_pool: usize, auth: Option<AuthCreds>) -> Self {
        let client = Self::new(addr, max_pool);
        *client.auth.write() = auth;
        client
    }

    pub fn set_auth(&self, auth: Option<AuthCreds>) {
        *self.auth.write() = auth;
        self.pool.lock().clear();
    }

    pub fn set_reconnect_hook(&self, hook: ReconnectHook) {
        *self.reconnect_hook.write() = Some(hook);
    }

    pub fn current_addr(&self) -> SocketAddr {
        *self.addr.read()
    }

    pub fn update_addr(&self, new_addr: SocketAddr) {
        let mut guard = self.addr.write();
        if *guard != new_addr {
            *guard = new_addr;
            self.pool.lock().clear();
        }
    }

    pub fn is_reconnecting(&self) -> bool {
        self.reconnecting.load(Ordering::Relaxed)
    }

    pub fn bytes_read_remote(&self) -> u64 {
        self.bytes_read_remote.load(Ordering::Relaxed)
    }

    pub fn bytes_written_remote(&self) -> u64 {
        self.bytes_written_remote.load(Ordering::Relaxed)
    }

    fn take_conn(&self) -> Result<PooledConn, FsError> {
        if let Some(conn) = self.pool.lock().pop() {
            return Ok(conn);
        }
        let addr = *self.addr.read();
        let auth = self.auth.read().clone();
        PooledConn::connect(addr, auth.as_ref(), &self.next_id)
    }

    fn open_fresh_conn(&self, skip_auth: bool) -> Result<PooledConn, FsError> {
        let addr = *self.addr.read();
        let auth = if skip_auth {
            None
        } else {
            self.auth.read().clone()
        };
        PooledConn::connect(addr, auth.as_ref(), &self.next_id)
    }

    fn return_conn(&self, conn: PooledConn) {
        let mut guard = self.pool.lock();
        if guard.len() < self.max_pool {
            guard.push(conn);
        }
    }

    fn try_recover_transport(&self) -> bool {
        if self.reconnecting.swap(true, Ordering::SeqCst) {
            // Another thread is already reconnecting; wait briefly for it
            std::thread::sleep(Duration::from_millis(300));
            return false;
        }
        let mut recovered = false;
        let backoffs = [200u64, 500, 1000, 2000];
        for delay_ms in backoffs {
            self.pool.lock().clear();
            if let Some(hook) = self.reconnect_hook.read().clone() {
                if let Some(new_addr) = hook() {
                    self.update_addr(new_addr);
                }
            }
            if let Ok(conn) = self.open_fresh_conn(false) {
                self.return_conn(conn);
                recovered = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        self.reconnecting.store(false, Ordering::SeqCst);
        recovered
    }

    fn rpc_inner(&self, op: Op, payload: &[u8], skip_auth: bool) -> Result<Vec<u8>, FsError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut last_err = None;
        for attempt in 0..2 {
            let mut conn = if skip_auth {
                self.open_fresh_conn(true)?
            } else if attempt == 0 {
                self.take_conn()?
            } else {
                self.open_fresh_conn(false)?
            };
            if let Err(e) = write_frame(&mut conn.writer, op, req_id, payload) {
                last_err = Some(e);
                continue;
            }
            match read_frame(&mut conn.reader) {
                Ok((status, resp_id, resp)) => {
                    if resp_id != req_id {
                        last_err = Some(FsError::Protocol(format!(
                            "Request ID mismatch: expected {req_id}, got {resp_id}"
                        )));
                        continue;
                    }
                    if !skip_auth {
                        self.return_conn(conn);
                    }
                    if status == Status::Ok {
                        return Ok(resp);
                    }
                    return Err(FsError::from_status(status));
                }
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or(FsError::RemoteIo))
    }

    fn rpc(&self, op: Op, payload: &[u8]) -> Result<Vec<u8>, FsError> {
        match self.rpc_inner(op, payload, false) {
            Ok(resp) => Ok(resp),
            Err(e @ FsError::Transport(_)) => {
                if self.try_recover_transport() {
                    return self.rpc_inner(op, payload, false);
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    pub fn ping(&self) -> Result<String, FsError> {
        let resp = self.rpc(Op::Ping, &[])?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    pub fn pair_init(
        &self,
        pc_id: &str,
        pc_name: &str,
        pc_pubkey: &[u8; 32],
    ) -> Result<PairInitResp, FsError> {
        let mut payload = Vec::with_capacity(4 + pc_id.len() + pc_name.len() + 32);
        push_str(&mut payload, pc_id)?;
        push_str(&mut payload, pc_name)?;
        payload.extend_from_slice(pc_pubkey);
        let resp = self.rpc_inner(Op::PairInit, &payload, true)?;
        if resp.len() < 4 {
            return Err(FsError::Protocol("Short pair_init response".into()));
        }
        let mut pos = 0usize;
        let id_len = u16::from_le_bytes(resp[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + id_len + 2 > resp.len() {
            return Err(FsError::Protocol("Truncated pair_init device_id".into()));
        }
        let device_id = String::from_utf8_lossy(&resp[pos..pos + id_len]).into_owned();
        pos += id_len;

        let name_len = u16::from_le_bytes(resp[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + name_len + 33 > resp.len() {
            return Err(FsError::Protocol("Truncated pair_init body".into()));
        }
        let device_name = String::from_utf8_lossy(&resp[pos..pos + name_len]).into_owned();
        pos += name_len;

        let mut phone_pubkey = [0u8; 32];
        phone_pubkey.copy_from_slice(&resp[pos..pos + 32]);
        pos += 32;
        let status = resp[pos];
        Ok(PairInitResp {
            device_id,
            device_name,
            phone_pubkey,
            status,
        })
    }

    pub fn pair_status(&self, pc_id: &str) -> Result<u8, FsError> {
        let mut payload = Vec::with_capacity(2 + pc_id.len());
        push_str(&mut payload, pc_id)?;
        let resp = self.rpc_inner(Op::PairStatus, &payload, true)?;
        if resp.is_empty() {
            return Err(FsError::Protocol("Empty pair_status response".into()));
        }
        Ok(resp[0])
    }

    pub fn stat(&self, path: &str) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 2);
        push_str(&mut payload, path)?;
        let resp = self.rpc(Op::Stat, &payload)?;
        decode_stat(&resp)
    }

    pub fn list(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 2);
        push_str(&mut payload, path)?;
        let resp = self.rpc(Op::List, &payload)?;
        decode_list(&resp)
    }

    pub fn read_range(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 14);
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&offset.to_le_bytes());
        payload.extend_from_slice(&len.to_le_bytes());
        let resp = self.rpc(Op::Read, &payload)?;
        self.bytes_read_remote
            .fetch_add(resp.len() as u64, Ordering::Relaxed);
        Ok(resp)
    }

    pub fn write_range(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 14 + data.len());
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&offset.to_le_bytes());
        payload.extend_from_slice(&(data.len() as u32).to_le_bytes());
        payload.extend_from_slice(data);
        let resp = self.rpc(Op::Write, &payload)?;
        if resp.len() < 4 {
            return Err(FsError::Protocol("Short write response".into()));
        }
        let written = u32::from_le_bytes(resp[0..4].try_into().unwrap());
        self.bytes_written_remote
            .fetch_add(written as u64, Ordering::Relaxed);
        Ok(written)
    }

    pub fn create(&self, path: &str, is_dir: bool, truncate: bool) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 4);
        push_str(&mut payload, path)?;
        payload.push(u8::from(is_dir));
        payload.push(u8::from(truncate));
        let resp = self.rpc(Op::Create, &payload)?;
        decode_stat(&resp)
    }

    pub fn truncate(&self, path: &str, size: u64) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 10);
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&size.to_le_bytes());
        let resp = self.rpc(Op::Truncate, &payload)?;
        decode_stat(&resp)
    }

    pub fn flush(&self, path: &str) -> Result<(), FsError> {
        let mut payload = Vec::with_capacity(path.len() + 2);
        push_str(&mut payload, path)?;
        self.rpc(Op::Flush, &payload)?;
        Ok(())
    }

    pub fn commit_close(&self, path: &str) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 2);
        push_str(&mut payload, path)?;
        let resp = self.rpc(Op::CommitClose, &payload)?;
        decode_stat(&resp)
    }

    pub fn delete(&self, path: &str) -> Result<(), FsError> {
        let mut payload = Vec::with_capacity(path.len() + 2);
        push_str(&mut payload, path)?;
        self.rpc(Op::Delete, &payload)?;
        Ok(())
    }

    pub fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), FsError> {
        let mut payload = Vec::with_capacity(old_path.len() + new_path.len() + 5);
        push_str(&mut payload, old_path)?;
        push_str(&mut payload, new_path)?;
        payload.push(u8::from(replace_if_exists));
        self.rpc(Op::Rename, &payload)?;
        Ok(())
    }

    pub fn statfs(&self) -> Result<StatFsInfo, FsError> {
        let resp = self.rpc(Op::StatFs, &[])?;
        decode_statfs(&resp)
    }

    pub fn query(&self, kind: u8, arg: &str) -> Result<Vec<QueryEntry>, FsError> {
        let mut payload = Vec::with_capacity(arg.len() + 3);
        payload.push(kind);
        push_str(&mut payload, arg)?;
        let resp = self.rpc(Op::Query, &payload)?;
        decode_query(&resp)
    }

    pub fn thumb(&self, path: &str, max_dim: u32) -> Result<Vec<u8>, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 6);
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&max_dim.to_le_bytes());
        self.rpc(Op::Thumb, &payload)
    }
}
