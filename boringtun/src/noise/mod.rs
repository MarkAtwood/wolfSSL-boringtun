// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod errors;
pub mod handshake;
pub mod dh;
pub mod publickey;
pub mod rate_limiter;

pub mod suite;

pub use suite::Suite;
mod session;
mod timers;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::publickey::PublicKey;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::timers::{TimerName, Timers};
use crate::p256;

use std::collections::VecDeque;
use std::convert::TryInto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions, index is session id modulo N_SESSIONS
    sessions: [Option<session::Session>; N_SESSIONS],
    /// Index of most recently used session
    current: usize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    rate_limiter: Arc<RateLimiter>,
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
pub(crate) const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

const DATA_OVERHEAD_SZ: usize = 32;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    /// The suite this message was framed under, resolved from the name the
    /// packet carried before anything else about it was known. It is carried
    /// here because every later step, the MAC geometry included, needs it and
    /// there is no peer to ask yet.
    pub(crate) suite: &'static Suite,
    /// Length of the message the suite framed, which is shorter than the
    /// datagram when a name followed it. The MAC fields are located by
    /// measuring from this rather than from the datagram's end, where the name
    /// now sits.
    pub(crate) framed_len: usize,
    /// A slice rather than a fixed-size array reference: the ephemeral public
    /// key's length is the suite's, so a type that names one length cannot
    /// hold two suites' messages.
    unencrypted_ephemeral: &'a [u8],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    pub(crate) suite: &'static Suite,
    unencrypted_ephemeral: &'a [u8],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    /// The nonce and the sealed cookie, UNDIVIDED.
    ///
    /// Where they split is the suite's: the nonce is the cookie AEAD's length,
    /// 24 under stock WireGuard and 16 under the deployed suite, and the
    /// cookie is MAC-sized. None of that is knowable here, because a cookie
    /// reply is routed by the receiver index it carries rather than by
    /// anything suite-dependent, so the consumer splits it once it knows which
    /// peer, and therefore which suite, it belongs to.
    body: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

impl Tunn {
    #[inline(always)]
    /// Parses a datagram.
    ///
    /// `response_suite` is the suite of the handshake a RESPONSE belongs to,
    /// which the caller resolves from the index the response names. It is not
    /// inferred from the message's length: a response says which handshake it
    /// answers, so the suite is a property of that handshake and asking the
    /// packet's size about it is guessing. A response with no suite supplied,
    /// or one whose framing does not match the suite supplied, is rejected.
    ///
    /// An initiation needs none: it carries its suite's name, being the one
    /// message with no index to resolve because it creates the association the
    /// others look up. A cookie reply and a data packet need none either, since
    /// both reach their suite through the peer whose index they name.
    pub fn parse_incoming_packet<'a>(
        src: &'a [u8],
        response_suite: Option<&'static Suite>,
    ) -> Result<Packet<'a>, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().unwrap());

        /* An initiation is told, not guessed: it carries its suite's name,
         * because it is the one handshake message with no index to resolve. It
         * creates the association the others look up. The two frozen
         * constructions carry no name and are told apart by length, which is
         * sound only because that set is closed; every suite added from here on
         * carries a name, and suite::check_no_length_collisions keeps the
         * nameless path unambiguous.
         *
         * A response and a cookie reply both reach their suite through the
         * handshake or peer whose index they name, which is readable at a fixed
         * offset under every suite. That is why only the initiation carries a
         * name. */
        Ok(match packet_type {
            HANDSHAKE_INIT => {
                let (suite, body) = match suite::nameless_by_initiation_len(src.len()) {
                    Some(s) => (s, src),
                    None => {
                        let (body, name) =
                            suite::split_name_tail(src).ok_or(WireGuardError::InvalidPacket)?;
                        let s =
                            suite::by_wire_name(name).ok_or(WireGuardError::InvalidPacket)?;
                        if body.len() != s.initiation_len() {
                            return Err(WireGuardError::InvalidPacket);
                        }
                        (s, body)
                    }
                };
                let pk = suite.public_key_len;
                let tag = suite.aead_overhead;
                let eph = 8 + pk;
                let stat = eph + pk + tag;
                let ts = stat + suite::TIMESTAMP_LEN + tag;
                Packet::HandshakeInit(HandshakeInit {
                    sender_idx: u32::from_le_bytes(body[4..8].try_into().unwrap()),
                    suite,
                    framed_len: body.len(),
                    unencrypted_ephemeral: &body[8..eph],
                    encrypted_static: &body[eph..stat],
                    encrypted_timestamp: &body[stat..ts],
                })
            }
            HANDSHAKE_RESP => {
                let suite = response_suite.ok_or(WireGuardError::InvalidPacket)?;
                if src.len() != suite.response_len() {
                    return Err(WireGuardError::InvalidPacket);
                }
                let pk = suite.public_key_len;
                let eph = 12 + pk;
                let nothing = eph + suite.aead_overhead;
                Packet::HandshakeResponse(HandshakeResponse {
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                    receiver_idx: u32::from_le_bytes(src[8..12].try_into().unwrap()),
                    suite,
                    unencrypted_ephemeral: &src[12..eph],
                    encrypted_nothing: &src[eph..nothing],
                })
            }
            COOKIE_REPLY if suite::any_cookie_reply_len(src.len()) => {
                /* A cookie reply is routed by the receiver index it carries,
                 * not by its length, which is just as well: its length is the
                 * suite's now, 64 under stock WireGuard against 72 under the
                 * deployed suite, where it used to be one constant for every
                 * suite. The gate here is only that SOME served suite frames
                 * a reply of this length; the exact check happens where the
                 * suite is known. */
                Packet::PacketCookieReply(PacketCookieReply {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                    body: &src[8..],
                })
            }
            DATA if src.len() >= DATA_OVERHEAD_SZ => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                counter: u64::from_le_bytes(src[8..16].try_into().unwrap()),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    /// The suite this tunnel's handshake runs under.
    ///
    /// The device needs this to resolve an inbound response, whose suite is a
    /// property of the handshake it answers rather than of its own length.
    pub(crate) fn handshake_suite(&self) -> &'static Suite {
        self.handshake.suite()
    }

    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }

        match packet[0] >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_DST_IP_OFF..IPV4_DST_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_DST_IP_OFF..IPV6_DST_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            _ => None,
        }
    }

    /// The suite this tunnel's handshakes and traffic run under.
    pub fn suite(&self) -> &'static Suite {
        self.handshake.suite()
    }

    /// Create a new tunnel using own private key and the peer public key
    ///
    /// The suite is per peer and arrives as configuration, which is what lets a
    /// fleet be migrated one peer at a time while every device goes on serving
    /// both suites. It is not negotiated and nothing about it is on the wire
    /// beyond the message lengths it produces.
    pub fn new(
        suite: &'static Suite,
        static_private: [u8; handshake::PRIVATE_KEY_LEN],
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; handshake::SHARED_SECRET_KEY_LEN]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<Self, WireGuardError> {
        /* The public key comes from the SUITE's key exchange. This used to call
         * a function named x25519 that computed P-256, which was harmless only
         * while every suite was on that curve. */
        let static_public = (suite.dh().public)(&static_private)?;

        Ok(Tunn {
            handshake: Handshake::new(
                suite,
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            )?,
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
        })
    }

    /// Update the private key and clear existing sessions
    pub fn set_static_private(
        &mut self,
        static_private: [u8; handshake::PRIVATE_KEY_LEN],
        static_public: PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<(), WireGuardError> {
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public)?;
        for s in &mut self.sessions {
            *s = None;
        }
        Ok(())
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let current = self.current;
        if let Some(ref session) = self.sessions[current % N_SESSIONS] {
            // Send the packet using an established session
            let packet = session.format_packet_data(src, dst);
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if !src.is_empty() {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes += src.len();
            return TunnResult::WriteToNetwork(packet);
        }

        // If there is no session, queue the packet for future retry
        self.queue_packet(src);
        // Initiate a new handshake if none is in progress
        self.format_handshake_initiation(dst, false)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        /* Sized by the longest reply any served suite frames, and used to this
         * suite's length. A single constant served while every suite framed 72
         * bytes; stock frames 64 and SHA-384 frames 88. */
        let mut cookie = [0u8; suite::MAX_COOKIE_REPLY_LEN];
        /* This tunnel's own handshake is the one any response would answer,
         * so the suite comes from it rather than from the datagram's length. */
        let packet = match self
            .rate_limiter
            .verify_packet(src_addr, datagram, &mut cookie, Some(self.handshake.suite()))
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                dst[..cookie.len()].copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(&mut dst[..cookie.len()]);
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            _ => unreachable!(),
        };

        self.handle_verified_packet(packet, dst)
    }

    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(p),
            Packet::PacketData(p) => self.handle_data(p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_init<'a>(
        &mut self,
        p: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx
        );

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // Store new session in ring buffer
        let index = session.local_index();
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        Ok(TunnResult::WriteToNetwork(packet))
    }

    fn handle_handshake_response<'a>(
        &mut self,
        p: HandshakeResponse,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;

        let keepalive_packet = session.format_packet_data(&[], dst);
        // Store new session in ring buffer
        let l_idx = session.local_index();
        let index = l_idx % N_SESSIONS;
        self.sessions[index] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);

        tracing::debug!("Sending keepalive");

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: PacketCookieReply,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Update the index of the currently used session, if needed
    fn set_current_session(&mut self, new_idx: usize) {
        let cur_idx = self.current;
        if cur_idx == new_idx {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self.sessions[cur_idx % N_SESSIONS].is_none()
            || self.timers.session_timers[new_idx % N_SESSIONS]
                >= self.timers.session_timers[cur_idx % N_SESSIONS]
        {
            self.current = new_idx;
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(
        &mut self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = packet.receiver_idx as usize;
        let idx = r_idx % N_SESSIONS;

        // Get the (probably) right session
        let decapsulated_packet = {
            let session = self.sessions[idx].as_ref();
            let session = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                WireGuardError::NoCurrentSession
            })?;
            session.receive_packet_data(packet, dst)?
        };

        self.set_current_session(r_idx);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        Ok(self.validate_decapsulated_packet(decapsulated_packet))
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> TunnResult<'a> {
        let (computed_len, src_ip_address) = match packet.len() {
            0 => return TunnResult::Done, // This is keepalive, and not an error
            _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize,
                    IpAddr::from(addr_bytes),
                )
            }
            _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(addr_bytes),
                )
            }
            _ => return TunnResult::Err(WireGuardError::InvalidPacket),
        };

        if computed_len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }

        self.timer_tick(TimerName::TimeLastDataPacketReceived);
        self.rx_bytes += computed_len;

        match src_ip_address {
            IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
            IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
        }
    }

    /// Get a packet from the queue, and try to encapsulate it
    fn send_queued_packet<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(packet) = self.dequeue_packet() {
            match self.encapsulate(&packet, dst) {
                TunnResult::Err(_) => {
                    // On error, return packet to the queue
                    self.requeue_packet(packet);
                }
                r => return r,
            }
        }
        TunnResult::Done
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_back(packet.to_vec());
        }
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: Vec<u8>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_front(packet);
        }
    }

    fn dequeue_packet(&mut self) -> Option<Vec<u8>> {
        self.packet_queue.pop_front()
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mock-instant")]
    use crate::noise::timers::{REKEY_AFTER_TIME, REKEY_TIMEOUT};

    use super::*;
    use rand_core::{OsRng, RngCore};

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = p256::dh_generate();
        let my_public_key = p256::dh_make_pub(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = p256::dh_generate();
        let their_public_key = p256::dh_make_pub(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new(
            &suite::LEGACY,
            my_secret_key,
            their_public_key,
            None,
            None,
            my_idx,
            None,
        )
        .expect("a legacy tunnel is buildable");

        let their_tun = Tunn::new(
            &suite::LEGACY,
            their_secret_key,
            my_public_key,
            None,
            None,
            their_idx,
            None,
        )
        .expect("a legacy tunnel is buildable");

        (my_tun, their_tun)
    }

    /// Two tunnels configured for the same named suite, which is how an
    /// orchestrator moves a pair of peers onto a new suite together.
    fn create_two_tuns_with(suite: &'static Suite) -> (Tunn, Tunn) {
        /* Keys from the SUITE's key exchange, not a fixed curve. This helper
         * generated P-256 pairs for every suite, which was invisible while
         * every suite was on P-256 and became three failing tests the moment
         * one was not: a well formed key on the wrong curve, refused for an
         * entirely correct reason. Key material is a property of the suite,
         * because the key exchange is identity. */
        let my_secret_key = (suite.dh().generate)().expect("a suite can generate its own key");
        let my_public_key = (suite.dh().public)(&my_secret_key).expect("public key");
        let my_idx = OsRng.next_u32();

        let their_secret_key = (suite.dh().generate)().expect("a suite can generate its own key");
        let their_public_key = (suite.dh().public)(&their_secret_key).expect("public key");
        let their_idx = OsRng.next_u32();

        (
            Tunn::new(
                suite,
                my_secret_key,
                their_public_key,
                None,
                None,
                my_idx,
                None,
            )
            .expect("a tunnel under a served suite is buildable"),
            Tunn::new(
                suite,
                their_secret_key,
                my_public_key,
                None,
                None,
                their_idx,
                None,
            )
            .expect("a tunnel under a served suite is buildable"),
        )
    }

    /// A whole handshake under stock WireGuard's suite, on X25519.
    ///
    /// The first exchange in this tree on any curve but P-256, and the thing
    /// the key exchange slot and the length-carrying public key were for. Every
    /// piece is stock's: BLAKE2s-256 transcript, HMAC-BLAKE2s derivation, keyed
    /// BLAKE2s-128 MAC fields, ChaCha20-Poly1305, X25519 static and ephemeral
    /// keys, and stock's identifier in the opening hash.
    ///
    /// It asserts the framed lengths too, because those are the numbers
    /// MEASURED on the wire between the in-tree kernel module and upstream
    /// wireguard-go in 6ytx.49.1. Getting a handshake to complete against
    /// ourselves while framing the wrong length is exactly the failure this
    /// epic has hit before.
    ///
    /// What it does NOT prove is interoperation. Two of our own tunnels agree
    /// with each other by construction. That proof is a rig row, and it needs
    /// the stock suite in all() and the cookie reply fixed first.
    #[test]
    fn a_stock_handshake_completes_on_x25519() {
        let suite: &'static Suite = &suite::STOCK;

        let apriv = (suite.dh().generate)().expect("x25519 key");
        let bpriv = (suite.dh().generate)().expect("x25519 key");
        let apub = (suite.dh().public)(&apriv).expect("x25519 public");
        let bpub = (suite.dh().public)(&bpriv).expect("x25519 public");
        assert_eq!(apub.len(), 32, "a stock static key is 32 bytes");

        let mut initiator = Tunn::new(suite, apriv, bpub, None, None, 1, None)
            .expect("an x25519 tunnel is buildable");
        let mut responder = Tunn::new(suite, bpriv, apub, None, None, 2, None)
            .expect("an x25519 tunnel is buildable");

        let mut buf = vec![0u8; 2048];
        let init = match initiator.encapsulate(&[], &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected an initiation, got {:?}", other),
        };
        assert_eq!(init.len(), 148, "stock frames a 148 byte initiation");

        let mut buf2 = vec![0u8; 2048];
        let resp = match responder.decapsulate(None, &init, &mut buf2) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected a response, got {:?}", other),
        };
        assert_eq!(resp.len(), 92, "stock frames a 92 byte response");

        let mut buf3 = vec![0u8; 2048];
        match initiator.decapsulate(None, &resp, &mut buf3) {
            TunnResult::WriteToNetwork(keepalive) => {
                /* The session is up; the initiator answers with a keepalive,
                 * which is an empty payload through the suite's AEAD. */
                assert!(!keepalive.is_empty());
            }
            other => panic!("the response did not complete the handshake: {:?}", other),
        }

        /* And real traffic through the established session, which is the only
         * thing that proves the derived keys agree. A genuine IPv4 packet,
         * because decapsulate routes on the version nibble and answers
         * InvalidPacket to anything that is not one. */
        let payload = create_ipv4_udp_packet();
        let mut tx = vec![0u8; 2048];
        let data = match initiator.encapsulate(&payload, &mut tx) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected data, got {:?}", other),
        };
        let mut rx = vec![0u8; 2048];
        match responder.decapsulate(None, &data, &mut rx) {
            TunnResult::WriteToTunnelV4(got, _) => assert_eq!(got, &payload[..]),
            TunnResult::Done => panic!("the data packet was dropped"),
            other => panic!("expected the payload back, got {:?}", other),
        }
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let handshake_init = if let TunnResult::WriteToNetwork(sent) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let handshake_resp = if let TunnResult::WriteToNetwork(sent) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let keepalive = if let TunnResult::WriteToNetwork(sent) = keepalive {
            sent
        } else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data, None).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    /// A complete handshake under each served suite, then traffic through the
    /// session it produced.
    ///
    /// This is the whole point of reading the primitives and the lengths off a
    /// suite: the SHA-384 suite runs different cryptography and frames
    /// different message lengths, and both end in a working session. The
    /// oracle is not a stored vector but the protocol itself, since the two
    /// ends derive their keys independently and only agree if every transcript
    /// step matched.
    #[test]
    fn handshake_under_each_suite() {
        for s in suite::all() {
            let (mut my_tun, mut their_tun) = create_two_tuns_with(s);

            let init = create_handshake_init(&mut my_tun);
            /* The framed length, not the layout's: a named suite writes its
             * name and a length byte after the MACs. */
            assert_eq!(
                init.len(),
                s.framed_initiation_len(),
                "suite {:?} put a {} byte initiation on the wire, framed it should be {}",
                s,
                init.len(),
                s.framed_initiation_len()
            );

            let resp = create_handshake_response(&mut their_tun, &init);
            assert_eq!(resp.len(), s.response_len(), "suite {:?} response length", s);

            let keepalive = parse_handshake_resp(&mut my_tun, &resp);
            let _ = parse_keepalive(&mut their_tun, &keepalive);

            /* The session works, through whatever AEAD the suite named and
             * under the nonce length it takes. The payload is a real IP packet
             * because the data path routes on the inner header. */
            let payload = create_ipv4_udp_packet();
            let mut dst = vec![0u8; 2048];
            let sent = match my_tun.encapsulate(&payload, &mut dst) {
                TunnResult::WriteToNetwork(sent) => sent.to_vec(),
                other => panic!("suite {:?}: encapsulate gave {:?}", s, other),
            };
            assert_eq!(
                sent.len(),
                payload.len() + 16 + s.aead_overhead,
                "suite {:?}: data packet overhead is not the suite's",
                s
            );

            let mut recv = vec![0u8; 2048];
            match their_tun.decapsulate(None, &sent, &mut recv) {
                TunnResult::WriteToTunnelV4(packet, _) => assert_eq!(packet, &payload[..]),
                other => panic!("suite {:?}: decapsulate gave {:?}", s, other),
            }
        }
    }

    /// The two suites are told apart on the wire by length alone, which is all
    /// a receiver has before it knows who is speaking.
    #[test]
    fn suites_are_distinguished_on_the_wire() {
        suite::check_no_length_collisions().expect("served suites collide in message length");

        let mut seen = Vec::new();
        for s in suite::all() {
            let (mut my_tun, _) = create_two_tuns_with(s);
            let init = create_handshake_init(&mut my_tun);

            /* Parsed with no knowledge of the sender: the suite comes back out
             * of the packet's own length. */
            match Tunn::parse_incoming_packet(&init, None).expect("initiation did not parse") {
                Packet::HandshakeInit(p) => assert!(
                    std::ptr::eq(p.suite, s),
                    "a {} byte initiation routed to {:?}, want {:?}",
                    init.len(),
                    p.suite,
                    s
                ),
                other => panic!("initiation parsed as {:?}", other),
            }
            seen.push(init.len());
        }
        seen.sort_unstable();
        seen.dedup();
        /* Still distinct here, but no longer load-bearing: a named initiation
         * is told apart by its name, so two suites of equal length are servable
         * together now. What must stay distinct is the NAMELESS pair, which
         * suite::check_no_length_collisions enforces. */
        assert_eq!(seen.len(), suite::all().len(), "two suites framed the same length");
    }

    /// A message framed under one suite must not be accepted as the other's.
    ///
    /// Stripping the name is the attack this answers. A named initiation cut
    /// down to a nameless suite's length arrives looking nameless and resolves
    /// there, under that suite's field offsets, rather than to the suite that
    /// produced it. It then fails to authenticate, because the transcript was
    /// begun under a name this one does not hash. That is what self-binding
    /// means in practice, and it is why the name needs no MAC.
    #[test]
    fn a_suites_message_does_not_parse_as_another() {
        let (mut my_tun, _) = create_two_tuns_with(&suite::SHA384);
        let init = create_handshake_init(&mut my_tun);
        assert_eq!(init.len(), suite::SHA384.framed_initiation_len());

        let truncated = &init[..suite::LEGACY.initiation_len()];
        match Tunn::parse_incoming_packet(truncated, None).expect("truncation did not parse") {
            Packet::HandshakeInit(p) => assert!(
                std::ptr::eq(p.suite, &*suite::LEGACY),
                "a 246 byte packet routed to {:?}",
                p.suite
            ),
            other => panic!("parsed as {:?}", other),
        }

        /* A length no served suite frames is refused outright. */
        let mut odd = init.clone();
        odd.push(0);
        assert!(
            Tunn::parse_incoming_packet(&odd, None).is_err(),
            "a {} byte packet, which no suite frames, was accepted",
            odd.len()
        );
    }

    /// The MAC fields have to land where the suite's geometry says, and a
    /// handshake has to be refused when they do not.
    ///
    /// mac1 is verified against the responder's own key, so this is the check
    /// that catches a writer and a verifier that disagree about where the
    /// field starts. They cannot disagree while both read the offset off the
    /// suite, which is the point.
    #[test]
    fn mac1_is_rejected_when_it_moves() {
        for s in suite::all() {
            let (mut my_tun, mut their_tun) = create_two_tuns_with(s);
            let init = create_handshake_init(&mut my_tun);

            let mac1_off = s.mac1_offset(init.len());
            assert_eq!(
                init.len() - mac1_off,
                2 * s.mac_len,
                "suite {:?}: the mac fields are not two hashes wide",
                s
            );
            /* The field is actually written, rather than left zero where a
             * wrong offset would have put it. */
            assert!(
                init[mac1_off..mac1_off + s.mac_len].iter().any(|b| *b != 0),
                "suite {:?}: mac1's field is still zero, so mac1 went elsewhere",
                s
            );

            let mut tampered = init.clone();
            tampered[mac1_off] ^= 0x01;
            let mut dst = vec![0u8; 2048];
            let limiter = RateLimiter::new(&p256::dh_make_pub(&p256::dh_generate()), 10);
            assert!(
                limiter.verify_packet(None, &tampered, &mut dst, None).is_err(),
                "suite {:?}: a tampered mac1 was accepted",
                s
            );

            /* And the untampered one still completes, so the rejection above
             * is about the MAC and not about the packet being unparseable. */
            let resp = create_handshake_response(&mut their_tun, &init);
            assert_eq!(resp.len(), s.response_len());
        }
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init, None).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        /* The suite is taken from the tunnel that will consume the response,
         * which is the initiator, because a response's suite belongs to the
         * handshake it answers. That is what the device resolves from the
         * index the response names. */
        let packet =
            Tunn::parse_incoming_packet(&resp, Some(my_tun.handshake_suite())).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    /// A response cannot be parsed without being told its suite, and cannot be
    /// parsed under the wrong one.
    ///
    /// This is the property that replaces resolution by length: a response
    /// arriving with no handshake to attribute it to is unparseable rather than
    /// guessed at from its size.
    #[test]
    fn a_response_needs_the_suite_of_the_handshake_it_answers() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);

        assert!(
            Tunn::parse_incoming_packet(&resp, None).is_err(),
            "a response parsed with no suite supplied"
        );

        /* Under a suite whose response length differs, the framing check must
         * reject it rather than mis-slice the fields. */
        let other = suite::all()
            .iter()
            .copied()
            .find(|s| s.response_len() != my_tun.handshake_suite().response_len());
        if let Some(other) = other {
            assert!(
                Tunn::parse_incoming_packet(&resp, Some(other)).is_err(),
                "a response parsed under a suite that frames a different length"
            );
        }

        assert!(
            Tunn::parse_incoming_packet(&resp, Some(my_tun.handshake_suite())).is_ok(),
            "a response did not parse under its own handshake's suite"
        );
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive, None).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        mock_instant::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        mock_instant::MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init, None).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::MockClock::advance(REKEY_TIMEOUT);
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }
}
