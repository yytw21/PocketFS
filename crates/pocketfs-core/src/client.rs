use crate::protocol::{
    decode_list, decode_query, decode_stat, decode_statfs, push_str, read_frame,
    read_frame_secure, take_array, take_str, write_frame, write_frame_secure, DirEntry, FsError,
    Op, QueryEntry, StatFsInfo, StatInfo, Status,
};
use crate::secure::{
    commitment, confirm_mac, connection_keys, ct_eq, one_time_code, resume_mac, session_key,
    transcript_hash, CipherState, CODE_ROLE_PC, CODE_ROLE_PHONE,
};
use parking_lot::{Mutex, RwLock};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::{BufReader, BufWriter};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

/// Session credentials produced by a successful dual-code handshake (or, in ADB mode,
/// by the random token the PC hands to the agent over the trusted adb channel).
#[derive(Clone)]
pub struct AuthCreds {
    pub session_id: String,
    pub key: [u8; 32],
}

impl std::fmt::Debug for AuthCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthCreds")
            .field("session_id", &self.session_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

pub type ReconnectHook = Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>;

struct PooledConn {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    tx: Option<CipherState>,
    rx: Option<CipherState>,
}

impl PooledConn {
    fn open(addr: SocketAddr, read_timeout: Duration) -> Result<Self, FsError> {
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(read_timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let reader_stream = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, reader_stream),
            writer: BufWriter::with_capacity(64 * 1024, stream),
            tx: None,
            rx: None,
        })
    }

    fn connect(addr: SocketAddr, auth: Option<&AuthCreds>, ids: &AtomicU32) -> Result<Self, FsError> {
        let mut conn = Self::open(addr, Duration::from_secs(15))?;
        if let Some(creds) = auth {
            conn.resume(creds, ids)?;
        }
        Ok(conn)
    }

    /// Plaintext request/response used only before the channel is encrypted.
    fn plain_rpc(&mut self, op: Op, payload: &[u8], ids: &AtomicU32) -> Result<Vec<u8>, FsError> {
        let req_id = ids.fetch_add(1, Ordering::Relaxed);
        write_frame(&mut self.writer, op, req_id, payload)?;
        let (status, resp_id, resp) = read_frame(&mut self.reader)?;
        if resp_id != req_id {
            return Err(FsError::Protocol("req_id mismatch".into()));
        }
        if status != Status::Ok {
            return Err(FsError::from_status(status));
        }
        Ok(resp)
    }

    /// Challenge-response session resume: the server picks a fresh nonce, so a captured
    /// exchange can never be replayed; the per-connection keys depend on both nonces.
    fn resume(&mut self, creds: &AuthCreds, ids: &AtomicU32) -> Result<(), FsError> {
        let mut cn = [0u8; 16];
        OsRng.fill_bytes(&mut cn);
        let mut p = Vec::with_capacity(2 + creds.session_id.len() + 16);
        push_str(&mut p, &creds.session_id)?;
        p.extend_from_slice(&cn);
        let resp = self.plain_rpc(Op::ResumeInit, &p, ids)?;
        let mut off = 0;
        let sn: [u8; 16] = take_array(&resp, &mut off)?;

        let proof = resume_mac(&creds.key, "client", &creds.session_id, &cn, &sn);
        let resp = self.plain_rpc(Op::ResumeProof, &proof, ids)?;
        let mut off = 0;
        let server_proof: [u8; 32] = take_array(&resp, &mut off)?;
        let expected = resume_mac(&creds.key, "server", &creds.session_id, &cn, &sn);
        if !ct_eq(&server_proof, &expected) {
            return Err(FsError::Protocol("Server failed session proof".into()));
        }
        let (c2s, s2c) = connection_keys(&creds.key, &cn, &sn);
        self.tx = Some(CipherState::new(&c2s));
        self.rx = Some(CipherState::new(&s2c));
        Ok(())
    }

    fn send(&mut self, op: Op, req_id: u32, payload: &[u8]) -> Result<(), FsError> {
        match self.tx.as_mut() {
            Some(cs) => write_frame_secure(&mut self.writer, cs, op, req_id, payload),
            None => write_frame(&mut self.writer, op, req_id, payload),
        }
    }

    fn recv(&mut self) -> Result<(Status, u32, Vec<u8>), FsError> {
        match self.rx.as_mut() {
            Some(cs) => read_frame_secure(&mut self.reader, cs),
            None => read_frame(&mut self.reader),
        }
    }
}

/// Information the phone sends about itself during the handshake.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub name: String,
    pub info: String,
}

/// A handshake that has exchanged keys and is waiting for the PC user to type the
/// code shown on the phone. Drop it to abort (the phone sees the disconnect).
pub struct PendingHandshake {
    conn: PooledConn,
    ids: AtomicU32,
    key: [u8; 32],
    pub peer: PeerInfo,
    pub addr: SocketAddr,
    /// Code to show on the PC; the phone user types it on the phone.
    pub local_code: String,
    expected_remote_code: String,
    attempts_left: u8,
    code_ok: bool,
}

/// What the phone user has done so far, as seen by [`PendingHandshake::poll_phone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneState {
    Waiting,
    /// The phone user typed the PC code and confirmed; only the PC side is left.
    Confirmed,
    /// Rejected, too many wrong codes, timed out, or the phone went away.
    Rejected,
}

#[derive(Debug)]
pub enum CodeCheck {
    Correct,
    Wrong { attempts_left: u8 },
    Exhausted,
}

impl PendingHandshake {
    /// Verifies the code the PC user typed (the one shown on the phone). Three tries.
    pub fn check_code(&mut self, entered: &str) -> CodeCheck {
        if self.attempts_left == 0 {
            return CodeCheck::Exhausted;
        }
        let entered: String = entered.chars().filter(|c| c.is_ascii_digit()).collect();
        if ct_eq(entered.as_bytes(), self.expected_remote_code.as_bytes()) {
            self.code_ok = true;
            return CodeCheck::Correct;
        }
        self.attempts_left -= 1;
        if self.attempts_left == 0 {
            CodeCheck::Exhausted
        } else {
            CodeCheck::Wrong {
                attempts_left: self.attempts_left,
            }
        }
    }

    /// Asks the phone how its user is doing. Call about once a second while the PC user
    /// types, so a rejection on the phone shows up on the PC right away.
    pub fn poll_phone(&mut self) -> PhoneState {
        match self.conn.plain_rpc(Op::HsStatus, &[], &self.ids) {
            Ok(r) if r.first() == Some(&1) => PhoneState::Confirmed,
            Ok(_) => PhoneState::Waiting,
            Err(_) => PhoneState::Rejected,
        }
    }

    /// Tells the phone the PC user declined, so its popup closes immediately.
    pub fn reject(mut self) {
        let _ = self.conn.plain_rpc(Op::HsConfirm, &[0u8; 32], &self.ids);
    }

    /// Sends the PC confirmation and waits (up to 3 minutes) for the phone user to
    /// type the PC code and confirm. Returns session credentials on success.
    pub fn confirm(mut self) -> Result<AuthCreds, FsError> {
        if !self.code_ok {
            return Err(FsError::PermissionDenied);
        }
        self.conn
            .reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(185)))?;
        let mac = confirm_mac(&self.key, CODE_ROLE_PC);
        let resp = self.conn.plain_rpc(Op::HsConfirm, &mac, &self.ids)?;
        let mut off = 0;
        let session_id = take_str(&resp, &mut off)?;
        let phone_mac: [u8; 32] = take_array(&resp, &mut off)?;
        if !ct_eq(&phone_mac, &confirm_mac(&self.key, CODE_ROLE_PHONE)) {
            return Err(FsError::Protocol("Phone confirmation MAC invalid".into()));
        }
        Ok(AuthCreds {
            session_id,
            key: self.key,
        })
    }
}

/// Starts the dual one-time-code handshake with a phone running PocketFS Agent.
/// Returns once both sides have derived the key and the phone is showing its popup.
pub fn begin_handshake(addr: SocketAddr, pc_name: &str, pc_info: &str) -> Result<PendingHandshake, FsError> {
    let ids = AtomicU32::new(1);
    let mut conn = PooledConn::open(addr, Duration::from_secs(20))?;

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk_pc = PublicKey::from(&sk).to_bytes();
    let mut n_pc = [0u8; 16];
    OsRng.fill_bytes(&mut n_pc);
    let commit = commitment(&pk_pc, &n_pc);

    let mut hello = Vec::new();
    push_str(&mut hello, pc_name)?;
    push_str(&mut hello, pc_info)?;
    hello.extend_from_slice(&commit);
    let resp = conn.plain_rpc(Op::HsHello, &hello, &ids)?;
    let mut off = 0;
    let phone_name = take_str(&resp, &mut off)?;
    let phone_info = take_str(&resp, &mut off)?;
    let pk_phone: [u8; 32] = take_array(&resp, &mut off)?;
    let n_phone: [u8; 16] = take_array(&resp, &mut off)?;

    let mut reveal = Vec::with_capacity(48);
    reveal.extend_from_slice(&pk_pc);
    reveal.extend_from_slice(&n_pc);
    conn.plain_rpc(Op::HsReveal, &reveal, &ids)?;

    let shared = sk.diffie_hellman(&PublicKey::from(pk_phone)).to_bytes();
    let th = transcript_hash(
        pc_name, pc_info, &commit, &phone_name, &phone_info, &pk_phone, &n_phone, &pk_pc, &n_pc,
    );
    let key = session_key(&shared, &th)
        .ok_or_else(|| FsError::Protocol("Phone sent an invalid public key".into()))?;

    Ok(PendingHandshake {
        conn,
        ids,
        key,
        peer: PeerInfo {
            name: phone_name,
            info: phone_info,
        },
        addr,
        local_code: one_time_code(&key, CODE_ROLE_PC),
        expected_remote_code: one_time_code(&key, CODE_ROLE_PHONE),
        attempts_left: 3,
        code_ok: false,
    })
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

/// Ops that may be blindly re-sent: repeating them gives the same end state.
fn is_idempotent(op: Op) -> bool {
    !matches!(
        op,
        Op::Create | Op::Delete | Op::Rename | Op::CommitClose | Op::InboxDone
    )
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
        self.open_fresh_conn()
    }

    fn open_fresh_conn(&self) -> Result<PooledConn, FsError> {
        let addr = *self.addr.read();
        let auth = self.auth.read().clone();
        PooledConn::connect(addr, auth.as_ref(), &self.next_id)
    }

    fn return_conn(&self, conn: PooledConn) {
        let mut guard = self.pool.lock();
        if guard.len() < self.max_pool {
            guard.push(conn);
        }
    }

    /// Returns true when the transport is usable again. Threads that arrive while
    /// another thread is reconnecting wait for it instead of failing immediately.
    fn try_recover_transport(&self) -> bool {
        if self.reconnecting.swap(true, Ordering::SeqCst) {
            let deadline = Instant::now() + Duration::from_secs(6);
            while self.reconnecting.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            // The other thread finished; let the caller retry once on its own.
            return !self.reconnecting.load(Ordering::SeqCst);
        }
        let mut recovered = false;
        for delay_ms in [200u64, 500, 1000, 2000] {
            self.pool.lock().clear();
            if let Some(hook) = self.reconnect_hook.read().clone() {
                if let Some(new_addr) = hook() {
                    self.update_addr(new_addr);
                }
            }
            match self.open_fresh_conn() {
                Ok(conn) => {
                    self.return_conn(conn);
                    recovered = true;
                    break;
                }
                // Session revoked / phone restarted: retrying cannot help.
                Err(FsError::PermissionDenied) => break,
                Err(_) => std::thread::sleep(Duration::from_millis(delay_ms)),
            }
        }
        self.reconnecting.store(false, Ordering::SeqCst);
        recovered
    }

    /// Returns the result plus `maybe_applied`: true when a non-idempotent request may
    /// already have been executed before the connection broke (caller reconciles).
    fn rpc_inner(&self, op: Op, payload: &[u8]) -> (Result<Vec<u8>, FsError>, bool) {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut last_err = None;
        let mut maybe_applied = false;
        for attempt in 0..2 {
            let conn = if attempt == 0 {
                self.take_conn()
            } else {
                self.open_fresh_conn()
            };
            let mut conn = match conn {
                Ok(c) => c,
                Err(e) => return (Err(e), maybe_applied),
            };
            if let Err(e) = conn.send(op, req_id, payload) {
                // Nothing reached the server (stale pooled socket); safe to retry.
                last_err = Some(e);
                continue;
            }
            match conn.recv() {
                Ok((status, resp_id, resp)) => {
                    if resp_id != req_id {
                        last_err = Some(FsError::Protocol(format!(
                            "Request ID mismatch: expected {req_id}, got {resp_id}"
                        )));
                        continue;
                    }
                    self.return_conn(conn);
                    if status == Status::Ok {
                        return (Ok(resp), maybe_applied);
                    }
                    return (Err(FsError::from_status(status)), maybe_applied);
                }
                Err(e) => {
                    if !is_idempotent(op) {
                        maybe_applied = true;
                    }
                    last_err = Some(e);
                    continue;
                }
            }
        }
        (Err(last_err.unwrap_or(FsError::RemoteIo)), maybe_applied)
    }

    fn rpc_tracked(&self, op: Op, payload: &[u8]) -> (Result<Vec<u8>, FsError>, bool) {
        let (res, applied) = self.rpc_inner(op, payload);
        match res {
            Err(FsError::Transport(e)) => {
                if self.try_recover_transport() {
                    let (res2, applied2) = self.rpc_inner(op, payload);
                    return (res2, applied || applied2);
                }
                (Err(FsError::Transport(e)), applied)
            }
            other => (other, applied),
        }
    }

    fn rpc(&self, op: Op, payload: &[u8]) -> Result<Vec<u8>, FsError> {
        self.rpc_tracked(op, payload).0
    }

    pub fn ping(&self) -> Result<String, FsError> {
        let resp = self.rpc(Op::Ping, &[])?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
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
        match self.rpc_tracked(Op::Create, &payload) {
            (Ok(resp), _) => decode_stat(&resp),
            // Our first attempt created the directory, then the reply was lost.
            (Err(FsError::AlreadyExists), true) if is_dir => self.stat(path),
            (Err(e), _) => Err(e),
        }
    }

    pub fn truncate(&self, path: &str, size: u64) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 10);
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&size.to_le_bytes());
        let resp = self.rpc(Op::Truncate, &payload)?;
        decode_stat(&resp)
    }

    pub fn set_mtime(&self, path: &str, mtime_ms: u64) -> Result<StatInfo, FsError> {
        let mut payload = Vec::with_capacity(path.len() + 10);
        push_str(&mut payload, path)?;
        payload.extend_from_slice(&mtime_ms.to_le_bytes());
        let resp = self.rpc(Op::SetMtime, &payload)?;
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
        match self.rpc_tracked(Op::Delete, &payload) {
            (Ok(_), _) => Ok(()),
            // The first attempt deleted it; the retry just could not find it any more.
            (Err(FsError::NotFound), true) => Ok(()),
            (Err(e), _) => Err(e),
        }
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
        match self.rpc_tracked(Op::Rename, &payload) {
            (Ok(_), _) => Ok(()),
            (Err(FsError::NotFound), true) if self.stat(new_path).is_ok() => Ok(()),
            (Err(e), _) => Err(e),
        }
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

    /// Long-poll for a phone-to-PC send batch. `wait_ms` is clamped to 12000ms on the phone.
    /// Returns `Ok(None)` when the poll times out with no pending job.
    pub fn wait_event(&self, wait_ms: u32) -> Result<Option<String>, FsError> {
        let payload = wait_ms.min(12_000).to_le_bytes();
        let resp = self.rpc(Op::EventWait, &payload)?;
        if resp.is_empty() {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&resp).into_owned()))
    }

    /// Acknowledge a phone-to-PC send batch with a JSON payload `{id, ok, dir, error}`.
    pub fn ack_event(&self, json: &str) -> Result<(), FsError> {
        self.rpc(Op::EventAck, json.as_bytes())?;
        Ok(())
    }

    /// Query the phone's receive directory (JSON `{"dir": "..."}`).
    pub fn inbox_info(&self) -> Result<String, FsError> {
        let resp = self.rpc(Op::InboxInfo, &[])?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    /// Notify the phone that PC->phone files have finished writing (JSON `{from, files:[...]}`).
    pub fn inbox_done(&self, json: &str) -> Result<(), FsError> {
        self.rpc(Op::InboxDone, json.as_bytes())?;
        Ok(())
    }
}
