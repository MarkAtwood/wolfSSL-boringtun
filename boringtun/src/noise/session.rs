// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::errors::WireGuardError;
use crate::noise::suite::Suite;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Session {
    pub(crate) receiving_index: u32,
    sending_index: u32,
    /// The suite this session's traffic is encrypted under.
    ///
    /// Carried per session rather than per device because a session outlives
    /// the handshake that made it, and a peer moved to another suite keeps
    /// decrypting its in-flight packets under the suite they were sealed with.
    suite: &'static Suite,
    /// The two directions' AEAD keys.
    ///
    /// Fixed at 32 bytes while the cipher is not: every AEAD this protocol
    /// names, AES-256-GCM and ChaCha20-Poly1305 alike, takes a 256 bit key, so
    /// the suite supplies the algorithm and the key length is the same for all
    /// of them. `Suite::aead_key_len` is what asserts that rather than assuming
    /// it.
    receiving_key: [u8; 32],
    sending_key: [u8; 32],
    sending_key_counter: AtomicUsize,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.receiving_index, self.sending_index
        )
    }
}

/// Where encrypted data resides in a data packet
const DATA_OFFSET: usize = 16;

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 16; // Suffice to reorder 64*16 = 1024 packets; can be increased at will
const N_BITS: u64 = WORD_SIZE * N_WORDS;

#[derive(Debug, Clone, Default)]
struct ReceivingKeyCounterValidator {
    /// In order to avoid replays while allowing for some reordering of the packets, we keep a
    /// bitmap of received packets, and the value of the highest counter
    next: u64,
    /// Used to estimate packet loss
    receive_cnt: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl ReceivingKeyCounterValidator {
    #[inline(always)]
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] |= 1 << bit;
    }

    #[inline(always)]
    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Clear the word that contains idx
    #[inline(always)]
    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        self.bitmap[word] = 0;
    }

    /// Returns true if bit is set, false otherwise
    #[inline(always)]
    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        ((self.bitmap[word] >> bit) & 1) == 1
    }

    /// Returns true if the counter was not yet received, and is not too far back
    #[inline(always)]
    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= self.next {
            // As long as the counter is growing no replay took place for sure
            return Ok(());
        }
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if !self.check_bit(counter) {
            Ok(())
        } else {
            Err(WireGuardError::DuplicateCounter)
        }
    }

    /// Marks the counter as received, and returns true if it is still good (in case during
    /// decryption something changed)
    #[inline(always)]
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if counter == self.next {
            // Usually the packets arrive in order, in that case we simply mark the bit and
            // increment the counter
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            // A packet arrived out of order, check if it is valid, and mark
            if self.check_bit(counter) {
                return Err(WireGuardError::InvalidCounter);
            }
            self.set_bit(counter);
            return Ok(());
        }
        // Packets where dropped, or maybe reordered, skip them and mark unused
        if counter - self.next >= N_BITS {
            // Too far ahead, clear all the bits
            for c in self.bitmap.iter_mut() {
                *c = 0;
            }
        } else {
            let mut i = self.next;
            while i % WORD_SIZE != 0 && i < counter {
                // Clear until i aligned to word size
                self.clear_bit(i);
                i += 1;
            }
            while i + WORD_SIZE < counter {
                // Clear whole word at a time
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                // Clear any remaining bits
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

impl Session {
    pub(super) fn new(
        suite: &'static Suite,
        local_index: u32,
        peer_index: u32,
        receiving_key: &[u8],
        sending_key: &[u8],
    ) -> Session {
        /* The key-derivation output is the suite's hash length, which is longer
         * than the AEAD key for any suite whose hash is wider than 256 bits.
         * Taking the leading bytes is exactly HKDF-Expand for this output
         * length, not a truncation this code invents. */
        let n = suite.aead_key_len;
        assert_eq!(n, 32, "this build's sessions hold a 32 byte aead key");
        let mut recv = [0u8; 32];
        let mut send = [0u8; 32];
        recv.copy_from_slice(&receiving_key[..n]);
        send.copy_from_slice(&sending_key[..n]);

        Session {
            receiving_index: local_index,
            sending_index: peer_index,
            suite,
            receiving_key: recv,
            sending_key: send,
            sending_key_counter: AtomicUsize::new(0),
            receiving_key_counter: Mutex::new(Default::default()),
        }
    }

    pub(super) fn local_index(&self) -> usize {
        self.receiving_index as usize
    }

    /// Returns true if receiving counter is good to use
    fn receiving_counter_quick_check(&self, counter: u64) -> Result<(), WireGuardError> {
        let counter_validator = self.receiving_key_counter.lock();
        counter_validator.will_accept(counter)
    }

    /// Returns true if receiving counter is good to use, and marks it as used {
    fn receiving_counter_mark(&self, counter: u64) -> Result<(), WireGuardError> {
        let mut counter_validator = self.receiving_key_counter.lock();
        let ret = counter_validator.mark_did_receive(counter);
        if ret.is_ok() {
            counter_validator.receive_cnt += 1;
        }
        ret
    }

    /// src - an IP packet from the interface
    /// dst - pre-allocated space to hold the encapsulating UDP packet to send over the network
    /// returns the size of the formatted packet
    pub(super) fn format_packet_data<'a>(&self, src: &[u8], dst: &'a mut [u8]) -> &'a mut [u8] {
        if dst.len() < src.len() + 4 + 4 + 8 + self.suite.aead_overhead {
            panic!("The destination buffer is too small");
        }

        let sending_key_counter = self.sending_key_counter.fetch_add(1, Ordering::Relaxed) as u64;

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&super::DATA.to_le_bytes());
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter.copy_from_slice(&sending_key_counter.to_le_bytes());

        // TODO: spec requires padding to 16 bytes, but actually works fine without it
        let n = {
            /* The suite's AEAD, and a nonce of the suite's own length, so a
             * suite naming ChaCha20-Poly1305 seals with a 12 byte nonce where
             * AES-GCM takes 16. */
            let overhead = self.suite.aead_overhead;
            self.suite.seal(
                &mut data[..src.len() + overhead],
                &self.sending_key,
                sending_key_counter,
                src,
                &[],
            );
            src.len() + overhead
        };

        &mut dst[..DATA_OFFSET + n]
    }

    /// packet - a data packet we received from the network
    /// dst - pre-allocated space to hold the encapsulated IP packet, to send to the interface
    ///       dst will always take less space than src
    /// return the size of the encapsulated packet on success
    pub(super) fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let ct_len = packet.encrypted_encapsulated_packet.len();
        if ct_len < self.suite.aead_overhead {
            return Err(WireGuardError::InvalidAeadTag);
        }
        let pt_len = ct_len - self.suite.aead_overhead;
        if dst.len() < pt_len {
            // This is a very incorrect use of the library, therefore panic and not error
            panic!("The destination buffer is too small");
        }
        if packet.receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        // Don't reuse counters, in case this is a replay attack we want to quickly check the counter without running expensive decryption
        self.receiving_counter_quick_check(packet.counter)?;

        self.suite.open(
            &mut dst[..pt_len],
            &self.receiving_key,
            packet.counter,
            packet.encrypted_encapsulated_packet,
            &[],
        )?;

        // After decryption is done, check counter again, and mark as received
        self.receiving_counter_mark(packet.counter)?;
        Ok(&mut dst[..pt_len])
    }

    /// Returns the estimated downstream packet loss for this session
    pub(super) fn current_packet_cnt(&self) -> (u64, u64) {
        let counter_validator = self.receiving_key_counter.lock();
        (counter_validator.next, counter_validator.receive_cnt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_replay_counter() {
        let mut c: ReceivingKeyCounterValidator = Default::default();

        assert!(c.mark_did_receive(0).is_ok());
        assert!(c.mark_did_receive(0).is_err());
        assert!(c.mark_did_receive(1).is_ok());
        assert!(c.mark_did_receive(1).is_err());
        assert!(c.mark_did_receive(63).is_ok());
        assert!(c.mark_did_receive(63).is_err());
        assert!(c.mark_did_receive(15).is_ok());
        assert!(c.mark_did_receive(15).is_err());

        for i in 64..N_BITS + 128 {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3).is_ok());
        for i in 0..=N_BITS * 2 {
            assert!(matches!(
                c.will_accept(i),
                Err(WireGuardError::InvalidCounter)
            ));
            assert!(c.mark_did_receive(i).is_err());
        }
        for i in N_BITS * 2 + 1..N_BITS * 3 {
            assert!(c.will_accept(i).is_ok());
        }
        assert!(matches!(
            c.will_accept(N_BITS * 3),
            Err(WireGuardError::DuplicateCounter)
        ));

        for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72 + 125).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 63).is_ok());

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_err());
    }

    use crate::noise::suite;
    use std::convert::TryInto;

    /// Two sessions facing each other under one suite, keyed from
    /// hash-length derivation output the way a finished handshake keys them.
    fn facing_sessions(suite: &'static Suite) -> (Session, Session) {
        /* 48 bytes, a SHA-384 KDF output, of which the session takes the
         * leading aead_key_len. Passing exactly 32 would hide a session that
         * assumed the key was the whole output. */
        let one: Vec<u8> = (0u8..48).collect();
        let two: Vec<u8> = (48u8..96).collect();
        (
            Session::new(suite, 1, 2, &one, &two),
            Session::new(suite, 2, 1, &two, &one),
        )
    }

    /// Seals one packet and returns the wire bytes.
    fn seal_one(sender: &Session, payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![0u8; DATA_OFFSET + payload.len() + 32];
        let n = sender.format_packet_data(payload, &mut wire).len();
        wire.truncate(n);
        wire
    }

    /// Opens wire bytes with the receiver, parsing the data header the way the
    /// receive path parses it.
    fn open_one(receiver: &Session, wire: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let packet = PacketData {
            receiver_idx: u32::from_le_bytes(wire[4..8].try_into().unwrap()),
            counter: u64::from_le_bytes(wire[8..16].try_into().unwrap()),
            encrypted_encapsulated_packet: &wire[DATA_OFFSET..],
        };
        let mut out = vec![0u8; wire.len()];
        let n = receiver.receive_packet_data(packet, &mut out)?.len();
        out.truncate(n);
        Ok(out)
    }

    /// The data phase has to carry traffic under a suite whose AEAD is not the
    /// deployed one, with a nonce of a different length.
    ///
    /// The handshake being agile buys nothing if the transport then encrypts
    /// every suite's traffic with the one cipher the code was written around,
    /// which is what this asserts is no longer the case.
    #[test]
    fn the_data_phase_runs_under_the_suites_own_aead() {
        let payload = b"a packet the data phase has to carry intact";

        for suite in [&*suite::LEGACY, &*suite::SHA384, &*suite::CHACHA20] {
            let (a, b) = facing_sessions(suite);
            let wire = seal_one(&a, payload);
            assert_eq!(
                wire.len(),
                DATA_OFFSET + payload.len() + suite.aead_overhead,
                "{:?} framed a data packet of the wrong length",
                suite
            );
            assert_eq!(
                open_one(&b, &wire).expect("the peer could not open the packet"),
                payload,
                "{:?} did not round trip a data packet",
                suite
            );

            /* The other direction too, since the two keys are different and a
             * session that mixed them up would still pass one way. */
            let wire = seal_one(&b, payload);
            assert_eq!(
                open_one(&a, &wire).expect("the peer could not open the reply"),
                payload
            );
        }
    }

    /// A keepalive is an empty payload, and the shorter AEAD path some ciphers
    /// take for small records is reached by exactly that.
    #[test]
    fn the_data_phase_carries_an_empty_payload() {
        for suite in [&*suite::LEGACY, &*suite::CHACHA20] {
            let (a, b) = facing_sessions(suite);
            let wire = seal_one(&a, &[]);
            assert_eq!(wire.len(), DATA_OFFSET + suite.aead_overhead);
            assert!(
                open_one(&b, &wire)
                    .expect("the peer could not open a keepalive")
                    .is_empty()
            );
        }
    }

    /// Sessions under two suites are not interchangeable.
    ///
    /// These two suites agree in every length, so the packets are the same size
    /// and the receiver has nothing to go on but the key, the nonce and the
    /// cipher. Which cipher actually ran is settled by
    /// `the_data_phase_ciphertext_matches_an_external_vector`; what this adds is
    /// that a peer moved to another suite cannot read the traffic.
    #[test]
    fn a_suites_traffic_does_not_open_under_another_suite() {
        let payload = b"traffic sealed under one suite";
        let (chacha_sender, _) = facing_sessions(&suite::CHACHA20);
        let (_, aes_receiver) = facing_sessions(&suite::SHA384);

        let wire = seal_one(&chacha_sender, payload);
        let aes_wire = seal_one(&facing_sessions(&suite::SHA384).0, payload);
        assert_eq!(
            wire.len(),
            aes_wire.len(),
            "the two suites frame different lengths, so this proves nothing"
        );
        assert_ne!(
            wire, aes_wire,
            "both suites produced the same ciphertext from the same keys"
        );

        assert!(
            matches!(
                open_one(&aes_receiver, &wire),
                Err(WireGuardError::InvalidAeadTag)
            ),
            "chacha20-poly1305 traffic opened under an aes-gcm session"
        );
    }

    /* The vectors below were computed once with pyca/cryptography 41.0.7, over
     * the first packet a session sends: counter zero, no additional data, and
     * a nonce of the AEAD's own length carrying that counter at offset 4. They
     * are the data phase's own output rather than the primitive's, so they pin
     * the whole path from a session's key to the bytes on the wire. */

    /// A 48 byte key-derivation output whose leading 32 bytes are the AEAD key.
    ///
    /// The trailing bytes are deliberately not key material: a session that
    /// took the trailing 32 bytes instead of the leading ones, which is the
    /// other way to read a 48 byte derivation output, would key with 0xFF and
    /// miss the vector.
    fn kat_session_key() -> Vec<u8> {
        let mut k: Vec<u8> = (0x40u8..0x60).collect();
        k.extend_from_slice(&[0xFF; 16]);
        k
    }

    /// Plaintext for the data phase vectors.
    const KAT_PAYLOAD: &[u8] = b"wolfGuard runtime multisuite";

    /// The first ChaCha20-Poly1305 data packet's payload, sealed.
    const KAT_CHACHA_PACKET: [u8; 44] = [
        0xF1, 0x71, 0x5A, 0xE4, 0xA3, 0x24, 0xC6, 0x3C, 0xB1, 0x3D, 0x66, 0x20, 0x9B, 0x2B, 0x93,
        0x07, 0x8F, 0x67, 0x7D, 0x92, 0x79, 0x56, 0xDE, 0x95, 0x03, 0x71, 0xBF, 0xED, 0x16, 0x70,
        0xAF, 0x96, 0xB4, 0x33, 0x5C, 0x26, 0x36, 0x7B, 0x7D, 0xCC, 0x18, 0xA3, 0x89, 0xD2,
    ];

    /// The same packet under the deployed suite, which is the format every
    /// peer in the field already speaks.
    const KAT_AES_GCM_PACKET: [u8; 44] = [
        0x72, 0x7D, 0x2F, 0x62, 0xBF, 0x23, 0xA0, 0xA3, 0x41, 0x44, 0x56, 0xA8, 0xA0, 0x0C, 0xDF,
        0x59, 0xA7, 0x4F, 0x2E, 0xBA, 0x48, 0x4C, 0xD5, 0xB7, 0x6F, 0xE4, 0x84, 0xCB, 0xA7, 0x5C,
        0xD7, 0xC0, 0x5C, 0x3D, 0x75, 0x3B, 0x87, 0xE9, 0x95, 0x6A, 0xF7, 0x40, 0xF0, 0x7E,
    ];

    /// The bytes a session puts on the wire have to be the cipher its suite
    /// names, byte for byte, against an implementation that shares no code with
    /// this one.
    ///
    /// This is what a round trip cannot show: both ends of a round trip run the
    /// same code, so a data phase that called one cipher under every suite's
    /// name would round trip perfectly. The deployed vector is the other half
    /// of it, pinning the format already in the field.
    #[test]
    fn the_data_phase_ciphertext_matches_an_external_vector() {
        let key = kat_session_key();
        for (suite, expected) in [
            (&*suite::CHACHA20, &KAT_CHACHA_PACKET),
            (&*suite::LEGACY, &KAT_AES_GCM_PACKET),
        ] {
            let sender = Session::new(suite, 1, 2, &key, &key);
            let wire = seal_one(&sender, KAT_PAYLOAD);
            assert_eq!(
                u64::from_le_bytes(wire[8..16].try_into().unwrap()),
                0,
                "the first packet a session sends is not at counter zero"
            );
            assert_eq!(
                &wire[DATA_OFFSET..],
                &expected[..],
                "{:?} put bytes on the wire that the external vector does not agree with",
                suite
            );
        }
        assert_ne!(
            KAT_CHACHA_PACKET, KAT_AES_GCM_PACKET,
            "the two vectors are equal, so neither says which cipher ran"
        );
    }
}
