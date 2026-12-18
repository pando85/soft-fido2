//! CTAP HID Message Handler
//!
//! Provides abstractions for processing CTAP HID messages and managing
//! the authenticator state machine.
//!
//! # Keepalive
//!
//! A host waits only a short time for an answer to a request (Firefox gives up after about
//! two seconds). A request that waits for the user, or for slow storage, takes longer than
//! that. While a request is processed, the authenticator must therefore send
//! CTAPHID_KEEPALIVE packets on the request's channel, at least every 100 ms.
//! [`CtapHidHandler::process_packet_with_keepalive`] does this for callers that own their
//! packet I/O: it is a drop-in replacement for [`CtapHidHandler::process_packet`] that also
//! takes the function used to write keepalive packets.

use crate::channel::ChannelManager;
use crate::ctaphid::{Cmd, ErrorCode, KeepaliveStatus, Message, Packet};
use crate::error::Result;

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use lazy_static::lazy_static;

/// Default interval between CTAPHID_KEEPALIVE packets while a request is processed
///
/// The CTAP HID transport asks for a keepalive at least every 100 ms.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);

lazy_static! {
    static ref MAJOR_VERSION: u8 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap_or(0);
    static ref MINOR_VERSION: u8 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap_or(0);
    static ref PATCH_VERSION: u8 = env!("CARGO_PKG_VERSION_PATCH").parse().unwrap_or(0);
}

/// Trait for handling CTAP commands
///
/// Implement this trait to process CTAP messages and generate responses.
/// The handler receives the command and data, and returns response data.
pub trait CommandHandler {
    /// Process a CTAP command
    ///
    /// Returns the response data, or an error if the command fails.
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> Result<Vec<u8>>;
}

/// CTAP HID Authenticator Handler
///
/// Manages the complete CTAP HID protocol including:
/// - Message assembly from packets
/// - Command dispatching
/// - Response generation
/// - Channel management
pub struct CtapHidHandler<H: CommandHandler> {
    /// Channel manager for message assembly
    channel_manager: ChannelManager,

    /// Command handler for processing CTAP commands
    command_handler: H,

    /// Interval between keepalive packets in [`Self::process_packet_with_keepalive`]
    keepalive_interval: Duration,
}

/// Result of feeding one packet to the channel manager
enum Assembled {
    /// A complete message to process
    Complete(Message),

    /// Packets to send back right away (nothing while a message is incomplete, or an error)
    Reply(Vec<Packet>),
}

/// Tells the keepalive thread that the request it covers has been processed
#[derive(Default)]
struct KeepaliveStop {
    done: Mutex<bool>,
    changed: Condvar,
}

impl KeepaliveStop {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.done.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop(&self) {
        *self.lock() = true;
        self.changed.notify_all();
    }
}

/// Stops the keepalive thread when dropped, also when the command handler panics, so the
/// thread scope never waits on a thread that keeps running.
struct StopOnDrop<'a>(&'a KeepaliveStop);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Writes `packet` every `interval` until `stop` is set or a write fails
///
/// The first packet is written once a full interval has passed, so a request that is
/// answered within one interval gets no keepalive.
fn send_keepalives<W, E>(stop: &KeepaliveStop, interval: Duration, packet: &Packet, mut write: W)
where
    W: FnMut(&Packet) -> std::result::Result<(), E>,
{
    let mut next = Instant::now() + interval;
    loop {
        let timeout = next.saturating_duration_since(Instant::now());
        let (done, _) = stop
            .changed
            .wait_timeout_while(stop.lock(), timeout, |done| !*done)
            .unwrap_or_else(PoisonError::into_inner);
        if *done {
            return;
        }
        drop(done);

        if write(packet).is_err() {
            return;
        }
        next += interval;
        let now = Instant::now();
        if next < now {
            // A slow write: keep the interval from now on instead of catching up in a burst
            next = now + interval;
        }
    }
}

impl<H: CommandHandler> CtapHidHandler<H> {
    /// Create a new CTAP HID handler
    pub fn new(command_handler: H) -> Self {
        Self {
            channel_manager: ChannelManager::new(),
            command_handler,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
        }
    }

    /// Set the keepalive interval used by [`Self::process_packet_with_keepalive`]
    ///
    /// Defaults to [`DEFAULT_KEEPALIVE_INTERVAL`] (100 ms). A zero interval disables
    /// keepalives.
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    /// Set the keepalive interval used by [`Self::process_packet_with_keepalive`]
    ///
    /// A zero interval disables keepalives.
    pub fn set_keepalive_interval(&mut self, interval: Duration) {
        self.keepalive_interval = interval;
    }

    /// Get the keepalive interval used by [`Self::process_packet_with_keepalive`]
    pub fn keepalive_interval(&self) -> Duration {
        self.keepalive_interval
    }

    /// Process a single HID packet
    ///
    /// Returns response packets if a complete message was assembled and processed.
    ///
    /// Nothing is sent while the command handler runs. A host may give up on a slow
    /// request; use [`Self::process_packet_with_keepalive`] to keep it waiting.
    pub fn process_packet(&mut self, packet: Packet) -> Result<Vec<Packet>> {
        match self.assemble(packet) {
            Assembled::Complete(message) => self.process_message(message),
            Assembled::Reply(packets) => Ok(packets),
        }
    }

    /// Process a single HID packet, sending CTAPHID_KEEPALIVE packets while the request runs
    ///
    /// Works like [`Self::process_packet`] and returns the same response packets, which the
    /// caller writes as before. In addition, while a CTAPHID_CBOR or CTAPHID_MSG request is in
    /// the command handler, a background thread passes a keepalive packet
    /// ([`KeepaliveStatus::Processing`], on the request's channel) to `write_keepalive` every
    /// [`Self::keepalive_interval`]:
    ///
    /// - A request answered within one interval gets no keepalive.
    /// - Packets that do not complete a CBOR/MSG request (continuation packets, INIT, PING,
    ///   WINK, CANCEL) never get a keepalive.
    /// - The keepalive thread is stopped and joined before this method returns, so no
    ///   keepalive is written after it returns, and none can follow the response.
    /// - The thread is woken as soon as the request is done, so the response is not delayed.
    ///
    /// `write_keepalive` runs on the keepalive thread, hence `Send`. Typically it writes the
    /// packet to the same device the caller reads requests from and writes responses to:
    /// the caller does not touch the device while this method runs. Keepalives are best
    /// effort: if `write_keepalive` returns an error, no further keepalive is sent for this
    /// request, and the error is dropped. Log it inside the closure if needed.
    ///
    /// CTAPHID_CANCEL is not handled while a request is in progress.
    ///
    /// # Example
    ///
    /// A worker loop with its own packet I/O:
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # fn example<H: soft_fido2_transport::CommandHandler>(
    /// #     device: soft_fido2_transport::UhidDevice,
    /// #     command_handler: H,
    /// # ) -> soft_fido2_transport::Result<()> {
    /// use soft_fido2_transport::{CtapHidHandler, Packet};
    ///
    /// let mut handler = CtapHidHandler::new(command_handler);
    /// let mut buffer = [0u8; 64];
    /// loop {
    ///     if device.read_packet(&mut buffer)?.is_none() {
    ///         continue;
    ///     }
    ///     let response = handler.process_packet_with_keepalive(
    ///         Packet::from_bytes(buffer),
    ///         |keepalive| device.write_packet(keepalive.as_bytes()),
    ///     )?;
    ///     for packet in &response {
    ///         device.write_packet(packet.as_bytes())?;
    ///     }
    /// }
    /// # }
    /// ```
    pub fn process_packet_with_keepalive<W, E>(
        &mut self,
        packet: Packet,
        write_keepalive: W,
    ) -> Result<Vec<Packet>>
    where
        W: FnMut(&Packet) -> std::result::Result<(), E> + Send,
    {
        let message = match self.assemble(packet) {
            Assembled::Complete(message) => message,
            Assembled::Reply(packets) => return Ok(packets),
        };

        let interval = self.keepalive_interval;
        if interval.is_zero() || !matches!(message.cmd, Cmd::Cbor | Cmd::Msg) {
            return self.process_message(message);
        }

        let keepalive = Packet::new_keepalive(message.cid, KeepaliveStatus::Processing);
        let stop = KeepaliveStop::default();

        thread::scope(|scope| {
            let spawned = thread::Builder::new()
                .name("ctaphid-keepalive".to_string())
                .spawn_scoped(scope, || {
                    send_keepalives(&stop, interval, &keepalive, write_keepalive)
                });
            // Without a thread the request is still processed, only without keepalives.
            let _stop = spawned.ok().map(|_| StopOnDrop(&stop));

            self.process_message(message)
        })
    }

    /// Feed one packet to the channel manager
    fn assemble(&mut self, packet: Packet) -> Assembled {
        let cid = packet.cid();
        match self.channel_manager.process_packet(packet) {
            // Got a complete message, process it
            Ok(Some(message)) => Assembled::Complete(message),
            // Need more packets
            Ok(None) => Assembled::Reply(vec![]),
            Err(e) => {
                // Error during assembly, send error response
                let error_code = match e {
                    crate::error::Error::InvalidSequence => ErrorCode::InvalidSeq,
                    crate::error::Error::InvalidChannel => ErrorCode::InvalidChannel,
                    crate::error::Error::MessageTooLarge => ErrorCode::InvalidLen,
                    crate::error::Error::Timeout => ErrorCode::MsgTimeout,
                    _ => ErrorCode::Other,
                };

                Assembled::Reply(vec![Packet::new_error(cid, error_code)])
            }
        }
    }

    /// Process a complete CTAP message
    fn process_message(&mut self, message: Message) -> Result<Vec<Packet>> {
        match message.cmd {
            Cmd::Ping => {
                // Echo the data back
                let response = Message::new(message.cid, Cmd::Ping, message.data, None);
                response.to_packets()
            }
            Cmd::Init => {
                // Allocate a new CID
                let new_cid = self.channel_manager.allocate_cid();

                // INIT response format:
                // - nonce (8 bytes) - echo from request
                // - new CID (4 bytes)
                // - protocol version (1 byte)
                // - major device version (1 byte)
                // - minor device version (1 byte)
                // - build device version (1 byte)
                // - capabilities (1 byte)

                let mut response_data = Vec::new();

                // Echo nonce (first 8 bytes of request)
                if message.data.len() >= 8 {
                    response_data.extend_from_slice(&message.data[..8]);
                } else {
                    // If nonce is too short, pad with zeros
                    response_data.extend_from_slice(&message.data);
                    response_data.resize(8, 0);
                }

                // New CID
                response_data.extend_from_slice(&new_cid.to_be_bytes());

                // Protocol version (CTAP HID version 2)
                response_data.push(2);

                // Device version (major.minor.build = 1.0.0)
                response_data.push(*MAJOR_VERSION); // Major
                response_data.push(*MINOR_VERSION); // Minor
                response_data.push(*PATCH_VERSION); // Build

                // Capabilities: CBOR (0x04)
                response_data.push(0x04);

                let response = Message::new(message.cid, Cmd::Init, response_data, None);
                response.to_packets()
            }
            Cmd::Wink => {
                // Simple wink acknowledgment (no data)
                let response = Message::new(message.cid, Cmd::Wink, vec![], None);
                response.to_packets()
            }
            Cmd::Cancel => {
                // Cancel transaction on this channel
                self.channel_manager.cancel_channel(message.cid);
                // No response for cancel
                Ok(vec![])
            }
            Cmd::Cbor | Cmd::Msg => {
                // Dispatch to command handler
                match self
                    .command_handler
                    .handle_command(message.cmd, &message.data)
                {
                    Ok(response_data) => {
                        let response = Message::new(message.cid, message.cmd, response_data, None);
                        response.to_packets()
                    }
                    Err(_e) => {
                        // Command handler error
                        Ok(vec![Packet::new_error(message.cid, ErrorCode::Other)])
                    }
                }
            }
            Cmd::Lock | Cmd::Keepalive | Cmd::Error => {
                // These are handled internally or are responses
                Ok(vec![Packet::new_error(message.cid, ErrorCode::InvalidCmd)])
            }
        }
    }

    /// Get a reference to the channel manager
    pub fn channel_manager(&self) -> &ChannelManager {
        &self.channel_manager
    }

    /// Get a mutable reference to the channel manager
    pub fn channel_manager_mut(&mut self) -> &mut ChannelManager {
        &mut self.channel_manager
    }

    /// Get a reference to the command handler
    pub fn command_handler(&self) -> &H {
        &self.command_handler
    }

    /// Get a mutable reference to the command handler
    pub fn command_handler_mut(&mut self) -> &mut H {
        &mut self.command_handler
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    /// Mock command handler for testing
    struct MockHandler;

    impl CommandHandler for MockHandler {
        fn handle_command(&mut self, _cmd: Cmd, data: &[u8]) -> Result<Vec<u8>> {
            // Echo the data back
            Ok(data.to_vec())
        }
    }

    #[test]
    fn test_ping_command() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        let data = vec![1, 2, 3, 4, 5];
        let message = Message::new(0x12345678, Cmd::Ping, data.clone(), None);
        let packets = message.to_packets().unwrap();

        // Process the packet
        let response_packets = ctap_handler.process_packet(packets[0].clone()).unwrap();

        assert!(!response_packets.is_empty());

        // Reassemble response
        let response = Message::from_packets(&response_packets, None).unwrap();
        assert_eq!(response.cmd, Cmd::Ping);
        assert_eq!(response.data, data);
    }

    #[test]
    fn test_init_command() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        // INIT with 8-byte nonce
        let nonce = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let message = Message::new(0xFFFFFFFF, Cmd::Init, nonce.clone(), None);
        let packets = message.to_packets().unwrap();

        // Process the packet
        let response_packets = ctap_handler.process_packet(packets[0].clone()).unwrap();

        assert!(!response_packets.is_empty());

        // Reassemble response
        let response = Message::from_packets(&response_packets, None).unwrap();
        assert_eq!(response.cmd, Cmd::Init);

        // Check response format
        assert_eq!(&response.data[..8], &nonce[..]); // Nonce echoed
        assert_eq!(response.data.len(), 17); // nonce(8) + cid(4) + version(1) + device(3) + caps(1)
    }

    #[test]
    fn test_cbor_command() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        let data = vec![0xA1, 0x01, 0x02]; // Some CBOR data
        let message = Message::new(0x99999999, Cmd::Cbor, data.clone(), None);
        let packets = message.to_packets().unwrap();

        // Process the packet
        let response_packets = ctap_handler.process_packet(packets[0].clone()).unwrap();

        assert!(!response_packets.is_empty());

        // Reassemble response
        let response = Message::from_packets(&response_packets, None).unwrap();
        assert_eq!(response.cmd, Cmd::Cbor);
        assert_eq!(response.data, data); // MockHandler echoes data
    }

    #[test]
    fn test_multi_packet_message() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        // Large message requiring multiple packets
        let data = vec![0x42; 100];
        let message = Message::new(0xABCDEF01, Cmd::Cbor, data.clone(), None);
        let packets = message.to_packets().unwrap();

        assert!(packets.len() > 1); // Should be fragmented

        // Process first packet - should return empty (need more packets)
        let response1 = ctap_handler.process_packet(packets[0].clone()).unwrap();
        assert!(response1.is_empty());

        // Process second packet - should return response
        let response2 = ctap_handler.process_packet(packets[1].clone()).unwrap();
        assert!(!response2.is_empty());

        // Reassemble response
        let response = Message::from_packets(&response2, None).unwrap();
        assert_eq!(response.data, data);
    }

    #[test]
    fn test_wink_command() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        let message = Message::new(0x77777777, Cmd::Wink, vec![], None);
        let packets = message.to_packets().unwrap();

        // Process the packet
        let response_packets = ctap_handler.process_packet(packets[0].clone()).unwrap();

        assert!(!response_packets.is_empty());

        // Reassemble response
        let response = Message::from_packets(&response_packets, None).unwrap();
        assert_eq!(response.cmd, Cmd::Wink);
        assert!(response.data.is_empty());
    }

    #[test]
    fn test_cancel_command() {
        let handler = MockHandler;
        let mut ctap_handler = CtapHidHandler::new(handler);

        // Start a multi-packet transaction
        let data = vec![0x55; 100];
        let message = Message::new(0x88888888, Cmd::Cbor, data, None);
        let packets = message.to_packets().unwrap();

        // Process first packet
        let _ = ctap_handler.process_packet(packets[0].clone()).unwrap();

        // Send cancel
        let cancel = Message::new(0x88888888, Cmd::Cancel, vec![], None);
        let cancel_packets = cancel.to_packets().unwrap();
        let response = ctap_handler
            .process_packet(cancel_packets[0].clone())
            .unwrap();

        // Cancel has no response
        assert!(response.is_empty());

        // Trying to continue the original transaction should fail
        let response2 = ctap_handler.process_packet(packets[1].clone());
        assert!(response2.is_err() || response2.unwrap()[0].cmd() == Some(Cmd::Error));
    }

    /// Answers every command after `delay`, like a request waiting on user verification.
    struct SlowHandler {
        delay: Duration,
        response: Vec<u8>,
    }

    impl CommandHandler for SlowHandler {
        fn handle_command(&mut self, _cmd: Cmd, _data: &[u8]) -> Result<Vec<u8>> {
            thread::sleep(self.delay);
            Ok(self.response.clone())
        }
    }

    struct PanickingHandler;

    impl CommandHandler for PanickingHandler {
        fn handle_command(&mut self, _cmd: Cmd, _data: &[u8]) -> Result<Vec<u8>> {
            panic!("command handler failed");
        }
    }

    const CID: u32 = 0x0BADCAFE;
    const RESPONSE: [u8; 2] = [0x00, 0xA0];

    fn slow_handler(delay: Duration) -> CtapHidHandler<SlowHandler> {
        CtapHidHandler::new(SlowHandler {
            delay,
            response: RESPONSE.to_vec(),
        })
    }

    /// A CBOR request split over two packets
    fn cbor_request() -> Vec<Packet> {
        let packets = Message::new(CID, Cmd::Cbor, vec![0x01; 100], None)
            .to_packets()
            .unwrap();
        assert_eq!(packets.len(), 2);
        packets
    }

    fn is_keepalive(packet: &Packet) -> bool {
        packet.cmd() == Some(Cmd::Keepalive)
    }

    /// Runs `request` through `handler` like a worker loop that writes keepalives and the
    /// response to one device, and returns everything written to that device.
    fn run_worker<H: CommandHandler>(
        handler: &mut CtapHidHandler<H>,
        request: Vec<Packet>,
    ) -> Vec<Packet> {
        let device = Mutex::new(Vec::new());
        for packet in request {
            let response = handler
                .process_packet_with_keepalive(packet, |keepalive| {
                    device.lock().unwrap().push(keepalive.clone());
                    Ok::<(), ()>(())
                })
                .unwrap();
            device.lock().unwrap().extend(response);
        }
        device.into_inner().unwrap()
    }

    #[test]
    fn test_default_keepalive_interval() {
        let handler = CtapHidHandler::new(MockHandler);
        assert_eq!(handler.keepalive_interval(), Duration::from_millis(100));
        assert_eq!(DEFAULT_KEEPALIVE_INTERVAL, Duration::from_millis(100));

        let mut handler = handler.with_keepalive_interval(Duration::from_millis(20));
        assert_eq!(handler.keepalive_interval(), Duration::from_millis(20));
        handler.set_keepalive_interval(Duration::from_millis(50));
        assert_eq!(handler.keepalive_interval(), Duration::from_millis(50));
    }

    #[test]
    fn test_slow_request_sends_keepalives_on_its_channel_before_the_response() {
        let mut handler = slow_handler(Duration::from_millis(200))
            .with_keepalive_interval(Duration::from_millis(20));

        let written = run_worker(&mut handler, cbor_request());

        let keepalives: Vec<_> = written.iter().filter(|p| is_keepalive(p)).collect();
        assert!(
            keepalives.len() >= 3,
            "expected keepalives during a 200 ms request, got {}",
            keepalives.len()
        );
        for keepalive in &keepalives {
            assert_eq!(keepalive.cid(), CID);
            assert_eq!(keepalive.payload_len(), Some(1));
            assert_eq!(keepalive.payload()[0], KeepaliveStatus::Processing.to_u8());
        }

        let first_response = written
            .iter()
            .position(|p| !is_keepalive(p))
            .expect("a response follows the keepalives");
        assert_eq!(first_response, keepalives.len(), "keepalives come first");
        assert!(
            written[first_response..].iter().all(|p| !is_keepalive(p)),
            "no keepalive may follow the response"
        );
        let response = Message::from_packets(&written[first_response..], None).unwrap();
        assert_eq!(response.cid, CID);
        assert_eq!(response.cmd, Cmd::Cbor);
        assert_eq!(response.data, RESPONSE);
    }

    #[test]
    fn test_no_keepalive_after_return() {
        let interval = Duration::from_millis(10);
        let mut handler =
            slow_handler(Duration::from_millis(100)).with_keepalive_interval(interval);
        let written = Arc::new(Mutex::new(0usize));

        let request = Message::new(CID, Cmd::Cbor, vec![0x01], None)
            .to_packets()
            .unwrap();
        let sink = Arc::clone(&written);
        handler
            .process_packet_with_keepalive(request[0].clone(), move |_| {
                *sink.lock().unwrap() += 1;
                Ok::<(), ()>(())
            })
            .unwrap();

        let at_return = *written.lock().unwrap();
        assert!(at_return > 0);
        thread::sleep(interval * 5);
        assert_eq!(*written.lock().unwrap(), at_return);
    }

    #[test]
    fn test_fast_request_sends_no_keepalive() {
        let mut handler = CtapHidHandler::new(MockHandler);

        let written = run_worker(&mut handler, cbor_request());

        assert!(!written.is_empty());
        assert!(written.iter().all(|p| !is_keepalive(p)), "{written:?}");
    }

    #[test]
    fn test_keepalive_response_matches_process_packet() {
        let request = cbor_request();
        let mut expected = Vec::new();
        let mut plain = slow_handler(Duration::ZERO);
        for packet in request.clone() {
            expected.extend(plain.process_packet(packet).unwrap());
        }

        let mut handler = slow_handler(Duration::from_millis(60))
            .with_keepalive_interval(Duration::from_millis(10));
        let written = run_worker(&mut handler, request);
        let response: Vec<_> = written.into_iter().filter(|p| !is_keepalive(p)).collect();

        assert_eq!(response, expected);
    }

    #[test]
    fn test_response_is_not_delayed_until_next_keepalive() {
        let mut handler = slow_handler(Duration::from_millis(20))
            .with_keepalive_interval(Duration::from_secs(30));

        let started = Instant::now();
        let written = run_worker(&mut handler, cbor_request());

        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(written.iter().all(|p| !is_keepalive(p)));
    }

    #[test]
    fn test_zero_interval_disables_keepalives() {
        let mut handler =
            slow_handler(Duration::from_millis(50)).with_keepalive_interval(Duration::ZERO);

        let written = run_worker(&mut handler, cbor_request());

        assert!(!written.is_empty());
        assert!(written.iter().all(|p| !is_keepalive(p)));
    }

    #[test]
    fn test_failed_keepalive_write_stops_keepalives() {
        let mut handler = slow_handler(Duration::from_millis(100))
            .with_keepalive_interval(Duration::from_millis(10));
        let mut attempts = 0;

        let request = Message::new(CID, Cmd::Cbor, vec![0x01], None)
            .to_packets()
            .unwrap();
        let response = handler
            .process_packet_with_keepalive(request[0].clone(), |_| {
                attempts += 1;
                Err("device gone")
            })
            .unwrap();

        assert_eq!(attempts, 1);
        let response = Message::from_packets(&response, None).unwrap();
        assert_eq!(response.data, RESPONSE);
    }

    #[test]
    fn test_ping_sends_no_keepalive() {
        let mut handler =
            CtapHidHandler::new(MockHandler).with_keepalive_interval(Duration::from_nanos(1));
        let request = Message::new(CID, Cmd::Ping, vec![1, 2, 3], None)
            .to_packets()
            .unwrap();

        let written = run_worker(&mut handler, request);

        assert!(written.iter().all(|p| !is_keepalive(p)));
        let response = Message::from_packets(&written, None).unwrap();
        assert_eq!(response.cmd, Cmd::Ping);
    }

    #[test]
    #[should_panic(expected = "command handler failed")]
    fn test_handler_panic_stops_keepalive_thread() {
        let mut handler = CtapHidHandler::new(PanickingHandler)
            .with_keepalive_interval(Duration::from_millis(10));
        let request = Message::new(CID, Cmd::Cbor, vec![0x01], None)
            .to_packets()
            .unwrap();

        // Returns (by panicking) instead of waiting forever on the keepalive thread.
        let _ = handler.process_packet_with_keepalive(request[0].clone(), |_| Ok::<(), ()>(()));
    }
}
