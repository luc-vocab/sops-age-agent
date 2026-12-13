use agent_linux::*;
use std::{collections::HashMap, os::fd::FromRawFd, time::Duration};
use tokio::{
    net::{UnixDatagram, UnixListener},
    sync::oneshot,
};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

mod proto {
    tonic::include_proto!("_");
}
use proto::{
    key_service_server::{KeyService, KeyServiceServer},
    *,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

#[derive(Default)]
struct Pending {
    next: AtomicU64,
    replies: Mutex<HashMap<u64, oneshot::Sender<Zeroizing<[u8; 32]>>>>,
}
struct Service {
    ipc: Arc<UnixDatagram>,
    pending: Arc<Pending>,
}
struct Cancel<'a>(&'a Service, u64);
impl Drop for Cancel<'_> {
    fn drop(&mut self) {
        if self
            .0
            .pending
            .replies
            .lock()
            .unwrap()
            .remove(&self.1)
            .is_some()
            && self.0.ipc.try_send(&self.1.to_ne_bytes()).is_err()
        {
            // A lost cancellation would leave an active job. Broker monitors our pidfd.
            std::process::exit(1)
        }
    }
}
fn denied() -> Status {
    audit("decrypt_rejected");
    Status::permission_denied("denied")
}
fn busy() -> Status {
    audit("limit");
    Status::resource_exhausted("busy")
}
#[tonic::async_trait]
impl KeyService for Service {
    async fn encrypt(
        &self,
        mut req: Request<EncryptRequest>,
    ) -> std::result::Result<Response<EncryptResponse>, Status> {
        use zeroize::Zeroize;
        req.get_mut().plaintext.zeroize();
        Err(denied())
    }
    async fn decrypt(
        &self,
        req: Request<DecryptRequest>,
    ) -> std::result::Result<Response<DecryptResponse>, Status> {
        let req = req.into_inner();
        let Some(key::KeyType::AgeKey(key)) = req.key.and_then(|k| k.key_type) else {
            return Err(denied());
        };
        if key.recipient.len() != 62
            || key.recipient.parse::<crate::Recipient>().is_err()
            || !armor(&req.ciphertext)
        {
            return Err(denied());
        }
        let id = self.pending.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let mut msg = id.to_ne_bytes().to_vec();
        msg.extend(key.recipient.as_bytes());
        msg.extend(req.ciphertext);
        {
            let mut map = self.pending.replies.lock().unwrap();
            if map.len() >= 4 {
                return Err(busy());
            }
            self.ipc.try_send(&msg).map_err(|_| busy())?;
            map.insert(id, tx);
        }
        let _cancel = Cancel(self, id);
        let dek = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| busy())?
            .map_err(|_| denied())?;
        Ok(Response::new(DecryptResponse {
            plaintext: dek.to_vec(),
        }))
    }
}
async fn serve() -> Result<()> {
    // SAFETY: broker transfers ownership of connected datagram and listener as fd 0,1.
    let (ipc, listener) = unsafe {
        (
            std::os::unix::net::UnixDatagram::from_raw_fd(0),
            std::os::unix::net::UnixListener::from_raw_fd(1),
        )
    };
    ipc.set_nonblocking(true)?;
    listener.set_nonblocking(true)?;
    let ipc = Arc::new(UnixDatagram::from_std(ipc)?);
    let listener = UnixListener::from_std(listener)?;
    let pending = Arc::new(Pending::default());
    let service = KeyServiceServer::new(Service {
        ipc: ipc.clone(),
        pending: pending.clone(),
    })
    .max_decoding_message_size(128 << 10)
    .max_encoding_message_size(64);
    sandbox(Domain::Front).inspect_err(|_| audit("frontend_sandbox_failed"))?;
    let incoming = tokio_stream::StreamExt::filter(
        tokio_stream::wrappers::UnixListenerStream::new(listener),
        |s| {
            s.as_ref().is_ok_and(|s| {
                s.peer_cred()
                    .is_ok_and(|c| c.uid() == nix::unistd::geteuid().as_raw())
            })
        },
    );
    let server = tonic::transport::Server::builder()
        .max_concurrent_streams(4)
        .http2_max_header_list_size(8192)
        .timeout(Duration::from_secs(6))
        .add_service(service)
        .serve_with_incoming(incoming);
    tokio::pin!(server);
    let mut buf = Zeroizing::new([0u8; 41]);
    loop {
        tokio::select! {
            _ = &mut server => return Err(std::io::ErrorKind::BrokenPipe.into()),
            res = ipc.recv(&mut *buf) => {
                let n = res?;
                check(n == 8 || n == 40)?;
                let id = u64::from_ne_bytes(buf[..8].try_into().unwrap());
                if let Some(tx) = pending.replies.lock().unwrap().remove(&id) && n == 40 {
                    let _ = tx.send(Zeroizing::new(buf[8..40].try_into().unwrap()));
                }
                use zeroize::Zeroize;
                buf.zeroize();
            }
        }
    }
}
pub fn run() -> Result<()> {
    use nix::sys::resource::*;
    setrlimit(Resource::RLIMIT_AS, 384 << 20, 384 << 20)?;
    setrlimit(Resource::RLIMIT_NOFILE, 64, 64)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn fuzz_wire_and_broker_decoders() {
        let recipient = "age1gz0ve6a4szu3zcsu53sjfc9xjs9wmn6gesha5ltg9xau0xu44c5s9q0yef";
        let ciphertext =
            b"-----BEGIN AGE ENCRYPTED FILE-----\nYQ==\n-----END AGE ENCRYPTED FILE-----\n";
        let wire = DecryptRequest {
            key: Some(Key {
                key_type: Some(key::KeyType::AgeKey(AgeKey {
                    recipient: recipient.into(),
                })),
            }),
            ciphertext: ciphertext.to_vec(),
        }
        .encode_to_vec();
        let local = [recipient.as_bytes(), ciphertext].concat();
        assert!(crate::broker::parse_open(&local).is_ok());
        for seed in [wire, local] {
            for pos in 0..seed.len() {
                for value in [0, 1, 10, 0x7f, 0x80, 0xff] {
                    let mut bytes = seed.clone();
                    bytes[pos] = value;
                    for input in [&bytes[..pos], &bytes[..]] {
                        if let Ok(req) = DecryptRequest::decode(input) {
                            let roundtrip = req.encode_to_vec();
                            assert!(DecryptRequest::decode(roundtrip.as_slice()).is_ok());
                        }
                        if let Ok((name, body)) = crate::broker::parse_open(input) {
                            assert_eq!(name.len(), 62);
                            assert!(armor(body));
                        }
                    }
                }
            }
        }
    }
}
