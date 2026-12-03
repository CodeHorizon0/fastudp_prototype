use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use pyo3::{
    exceptions::{PyBlockingIOError, PyOSError, PyValueError},
    prelude::*,
    types::PyBytes,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, WriteHalf},
    net::{UdpSocket, lookup_host},
    sync::{Mutex, mpsc, watch},
    task::{JoinHandle, JoinSet},
};
use udp_stream::{UdpListener, UdpStream};
use zeroize::Zeroizing;

mod pq;

const MAX_PACKET_SIZE: usize = 4096;
const QUEUE_SIZE: usize = 1024;

type Address = (String, u16);
type Command = (Vec<u8>, SocketAddr);
type Event = io::Result<(Vec<u8>, SocketAddr)>;

fn address(addr: SocketAddr) -> Address {
    (addr.ip().to_string(), addr.port())
}

async fn resolve(host: &str, port: u16, ipv4: Option<bool>) -> io::Result<SocketAddr> {
    lookup_host((host, port))
        .await?
        .find(|addr| ipv4.is_none_or(|v4| addr.is_ipv4() == v4))
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no compatible address"))
}

struct Actor {
    listener: Option<UdpListener>,
    writers: HashMap<SocketAddr, WriteHalf<UdpStream>>,
    readers: JoinSet<SocketAddr>,
    events: mpsc::Sender<Event>,
    max_peers: usize,
    idle_timeout: Option<Duration>,
}

impl Actor {
    fn add_peer(&mut self, stream: UdpStream, peer: SocketAddr) {
        let (mut reader, writer) = tokio::io::split(stream);
        self.writers.insert(peer, writer);
        let events = self.events.clone();
        let idle_timeout = self.idle_timeout;
        self.readers.spawn(async move {
            // A full UDP buffer prevents AsyncRead from splitting a datagram.
            let mut buffer = vec![0_u8; 65536];
            loop {
                let result = if let Some(duration) = idle_timeout {
                    match tokio::time::timeout(duration, reader.read(&mut buffer)).await {
                        Ok(result) => result,
                        Err(_) => break,
                    }
                } else {
                    reader.read(&mut buffer).await
                };
                match result {
                    Ok(size) if size > 0 && size <= MAX_PACKET_SIZE => {
                        if let Err(mpsc::error::TrySendError::Closed(_)) =
                            events.try_send(Ok((buffer[..size].to_vec(), peer)))
                        {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(err) => {
                        let _ = events.try_send(Err(err));
                        break;
                    }
                }
            }
            peer
        });
    }

    async fn send(&mut self, (data, peer): Command) {
        let result = match self.writers.get_mut(&peer) {
            Some(writer) => match writer.write(&data).await {
                Ok(size) if size == data.len() => Ok(()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial UDP write",
                )),
                Err(err) => Err(err),
            },
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "unknown UDP peer",
            )),
        };
        if let Err(err) = result {
            let _ = self.events.try_send(Err(err));
        }
    }

    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut closing: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = closing.changed() => break,
                command = commands.recv() => {
                    match command {
                        Some(command) => self.send(command).await,
                        None => break,
                    }
                }
                accepted = async {
                    match &self.listener {
                        Some(listener) => listener.accept().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match accepted {
                        Ok((stream, peer)) => {
                            if self.writers.len() < self.max_peers {
                                self.add_peer(stream, peer);
                            }
                        }
                        Err(err) => {
                            let _ = self.events.try_send(Err(err));
                            break;
                        }
                    }
                }
                Some(result) = self.readers.join_next() => {
                    match result {
                        Ok(peer) => {
                            self.writers.remove(&peer);
                            if self.listener.is_none() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = self.events.try_send(Err(io::Error::other(err.to_string())));
                            break;
                        }
                    }
                }
            }
        }
        commands.close();
        while let Some(command) = commands.recv().await {
            self.send(command).await;
        }
        self.readers.abort_all();
        while self.readers.join_next().await.is_some() {}
        self.writers.clear();
        // Drop the listener before reporting completion so the port can be rebound.
        self.listener.take();
    }
}

#[pyclass(module = "fastudp._native")]
struct Endpoint {
    local_addr: SocketAddr,
    peer_addr: Option<SocketAddr>,
    commands: mpsc::Sender<Command>,
    events: Arc<Mutex<mpsc::Receiver<Event>>>,
    closing: watch::Sender<bool>,
    finished: watch::Receiver<bool>,
    task: JoinHandle<()>,
}

impl Endpoint {
    fn start(
        listener: Option<UdpListener>,
        stream: Option<UdpStream>,
        local_addr: SocketAddr,
        peer_addr: Option<SocketAddr>,
        max_peers: usize,
        idle_timeout: Option<Duration>,
    ) -> Self {
        let (commands_tx, commands_rx) = mpsc::channel(QUEUE_SIZE);
        let (events_tx, events_rx) = mpsc::channel(QUEUE_SIZE);
        let (closing_tx, closing_rx) = watch::channel(false);
        let (finished_tx, finished_rx) = watch::channel(false);
        let mut actor = Actor {
            listener,
            writers: HashMap::new(),
            readers: JoinSet::new(),
            events: events_tx,
            max_peers,
            idle_timeout,
        };
        if let (Some(stream), Some(peer)) = (stream, peer_addr) {
            actor.add_peer(stream, peer);
        }
        let task = tokio::spawn(async move {
            actor.run(commands_rx, closing_rx).await;
            let _ = finished_tx.send(true);
        });
        Self {
            local_addr,
            peer_addr,
            commands: commands_tx,
            events: Arc::new(Mutex::new(events_rx)),
            closing: closing_tx,
            finished: finished_rx,
            task,
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[pymethods]
impl Endpoint {
    fn local_addr(&self) -> Address {
        address(self.local_addr)
    }

    fn peer_addr(&self) -> Option<Address> {
        self.peer_addr.map(address)
    }

    fn sendto(&self, data: &[u8], addr: Address) -> PyResult<()> {
        if *self.closing.borrow() || self.commands.is_closed() {
            return Err(PyOSError::new_err("UDP endpoint is closed"));
        }
        if data.is_empty() || data.len() > MAX_PACKET_SIZE {
            return Err(PyValueError::new_err(
                "packet size must be between 1 and 4096 bytes",
            ));
        }
        let ip = addr
            .0
            .parse()
            .map_err(|_| PyValueError::new_err("expected an IP address"))?;
        let peer = SocketAddr::new(ip, addr.1);
        if self.peer_addr.is_some_and(|expected| expected != peer) {
            return Err(PyValueError::new_err("address differs from connected peer"));
        }
        self.commands
            .try_send((data.to_vec(), peer))
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    PyBlockingIOError::new_err("UDP send queue is full")
                }
                mpsc::error::TrySendError::Closed(_) => {
                    PyOSError::new_err("UDP endpoint is closed")
                }
            })
    }

    fn recv<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let events = self.events.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let event = events.lock().await.recv().await;
            match event {
                Some(Ok((data, peer))) => {
                    Python::attach(|py| Ok(Some((PyBytes::new(py, &data).unbind(), address(peer)))))
                }
                Some(Err(err)) => Err(PyOSError::new_err(err.to_string())),
                None => Ok(None),
            }
        })
    }

    fn close(&self) {
        let _ = self.closing.send(true);
    }

    fn wait_closed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let mut finished = self.finished.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            while !*finished.borrow_and_update() {
                if finished.changed().await.is_err() {
                    break;
                }
            }
            Ok(())
        })
    }
}

#[pyfunction]
#[pyo3(signature = (host, port, max_peers=65535, idle_timeout=300.0))]
fn bind(
    py: Python<'_>,
    host: String,
    port: u16,
    max_peers: usize,
    idle_timeout: f64,
) -> PyResult<Bound<'_, PyAny>> {
    if max_peers == 0 {
        return Err(PyValueError::new_err("max_peers must be positive"));
    }
    let idle_timeout = Duration::try_from_secs_f64(idle_timeout)
        .ok()
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| PyValueError::new_err("idle_timeout must be positive and finite"))?;
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let addr = resolve(&host, port, None).await?;
        let listener = UdpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok(Endpoint::start(
            Some(listener),
            None,
            local,
            None,
            max_peers,
            Some(idle_timeout),
        ))
    })
}

#[pyfunction]
fn connect(
    py: Python<'_>,
    host: String,
    port: u16,
    local_host: String,
    local_port: u16,
) -> PyResult<Bound<'_, PyAny>> {
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let local = resolve(&local_host, local_port, None).await?;
        let peer = resolve(&host, port, Some(local.is_ipv4())).await?;
        let socket = UdpSocket::bind(local).await?;
        socket.connect(peer).await?;
        let stream = UdpStream::from_tokio(socket, peer).await?;
        let local = stream.local_addr()?;
        Ok(Endpoint::start(
            None,
            Some(stream),
            local,
            Some(peer),
            1,
            None,
        ))
    })
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Endpoint>()?;
    module.add_function(wrap_pyfunction!(bind, module)?)?;
    module.add_function(wrap_pyfunction!(connect, module)?)?;
    module.add("UDP_STREAM_VERSION", "0.0.13")?;
    pq::register(module)?;
    Ok(())
}
