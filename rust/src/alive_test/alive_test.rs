// SPDX-FileCopyrightText: 2024 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use crate::alive_test::AliveTestError;
use crate::alive_test::arp::forge_arp_request;
use crate::alive_test::icmp::{
    forge_icmp_v4, forge_icmp_v6, forge_icmp_v6_for_host_discovery, forge_neighbor_solicit,
};
use crate::nasl::raw_ip_utils::{
    raw_ip_utils::{FIX_IPV6_HEADER_LENGTH, send_v4_packet, send_v6_packet},
    tcp_ping::{FILTER_PORT, forge_tcp_ping_ipv4, forge_tcp_ping_ipv6},
};

use crate::models::{AliveTestMethods, Host};
use crate::nasl::utils::function::utils::DEFAULT_TIMEOUT;

use futures::StreamExt;
use pnet::packet::arp::{ArpOperations, ArpPacket};
use pnet::packet::icmpv6::{Icmpv6Packet, Icmpv6Types};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::collections::HashSet;
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::sync::oneshot;
use tokio::time::sleep;

use std::net::IpAddr;

use cidr::Ipv6Cidr;
use pcap::{Active, Capture, Inactive, PacketCodec, PacketStream};
use pnet::packet::{
    icmp::{IcmpTypes, *},
    ipv4::Ipv4Packet,
};

const DEFAULT_PORT_LIST: [u16; 20] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900,
    8080,
];

const MIN_ALLOWED_PACKET_LEN: usize = 16;
/// Layer 2 frame offset where the interesting payload start
const L2_FRAME_OFFSET: usize = 16;
const BITS_PER_WORD_IP_HEADER_LEN_INCREMENT: usize = 32;
const BITS_PER_BYTE: usize = 8;
/// Minimum IPv4 header length in bytes (IHL = 5)
const MIN_IPV4_HEADER_LEN: usize = 20;

struct AliveTestCtlStop;

#[derive(Debug, Clone)]
struct AliveHostInfo {
    ip: String,
    detection_method: AliveTestMethods,
}

struct PktCodec;

impl PacketCodec for PktCodec {
    type Item = Box<[u8]>;

    fn decode(&mut self, packet: pcap::Packet) -> Self::Item {
        packet.data.into()
    }
}

fn pkt_stream(
    capture_inactive: Capture<Inactive>,
) -> Result<PacketStream<Active, PktCodec>, pcap::Error> {
    let cap = capture_inactive
        .promisc(false)
        .timeout(DEFAULT_TIMEOUT * 1000)
        .immediate_mode(true)
        .open()?
        .setnonblock()?;
    cap.stream(PktCodec)
}

enum EtherTypes {
    EtherTypeIpv4,
    EtherTypeIpv6,
    EtherTypeArp,
}

impl TryFrom<&[u8]> for EtherTypes {
    type Error = AliveTestError;

    fn try_from(val: &[u8]) -> Result<Self, Self::Error> {
        match *val {
            [0x08, 0x00] => Ok(EtherTypes::EtherTypeIpv4),
            [0x08, 0x06] => Ok(EtherTypes::EtherTypeArp),
            [0x86, 0xDD] => Ok(EtherTypes::EtherTypeIpv6),
            _ => Err(AliveTestError::InvalidEtherType),
        }
    }
}

fn process_ipv4_packet(packet: &[u8]) -> Result<Option<AliveHostInfo>, AliveTestError> {
    let pkt = Ipv4Packet::new(&packet[L2_FRAME_OFFSET..]).ok_or_else(|| {
        AliveTestError::CreateIpPacketFromWrongBufferSize((packet.len() - L2_FRAME_OFFSET) as i64)
    })?;
    // IP header length is given in increments of 32 bits
    // Then, the header length in bytes is = hl * 32 bits per words / 8bits per byte;
    let header_len =
        pkt.get_header_length() as usize * BITS_PER_WORD_IP_HEADER_LEN_INCREMENT / BITS_PER_BYTE;
    // The IP header length is an untrusted input, check against the minimal IPv4 header length
    if header_len < MIN_IPV4_HEADER_LEN {
        return Err(AliveTestError::WrongPacketLength);
    }
    let payload = packet
        .get(L2_FRAME_OFFSET + header_len..)
        .ok_or(AliveTestError::WrongPacketLength)?;
    if pkt.get_next_level_protocol() == IpNextHeaderProtocols::Icmp {
        let icmp_pkt = IcmpPacket::new(payload).ok_or(
            AliveTestError::CreateIcmpPacketFromWrongBufferSize(payload.len() as i64),
        )?;
        if icmp_pkt.get_icmp_type() == IcmpTypes::EchoReply
            && pkt.get_next_level_protocol() == IpNextHeaderProtocols::Icmp
        {
            return Ok(Some(AliveHostInfo {
                ip: pkt.get_source().to_string(),
                detection_method: AliveTestMethods::Icmp,
            }));
        }
    }
    if pkt.get_next_level_protocol() == IpNextHeaderProtocols::Tcp {
        let tcp_packet = TcpPacket::new(payload).ok_or(
            AliveTestError::CreateTcpPacketFromWrongBufferSize(payload.len() as i64),
        )?;
        if tcp_packet.get_destination() == FILTER_PORT {
            return Ok(Some(AliveHostInfo {
                ip: pkt.get_source().to_string(),
                detection_method: AliveTestMethods::TcpSyn,
            }));
        }
    }
    Ok(None)
}

fn process_ipv6_packet(packet: &[u8]) -> Result<Option<AliveHostInfo>, AliveTestError> {
    let pkt = Ipv6Packet::new(&packet[L2_FRAME_OFFSET..]).ok_or(
        AliveTestError::CreateIpPacketFromWrongBufferSize(packet.len() as i64),
    )?;
    if pkt.get_next_header() == IpNextHeaderProtocols::Icmpv6 {
        let icmp_pkt = Icmpv6Packet::new(&packet[L2_FRAME_OFFSET + FIX_IPV6_HEADER_LENGTH..])
            .ok_or(AliveTestError::CreateIcmpPacketFromWrongBufferSize(
                packet[..].len() as i64,
            ))?;
        let make_alive_host_ctl = |pkt: Ipv6Packet<'_>, method| {
            Ok(Some(AliveHostInfo {
                ip: pkt.get_source().to_string(),
                detection_method: method,
            }))
        };

        match icmp_pkt.get_icmpv6_type() {
            Icmpv6Types::EchoReply => return make_alive_host_ctl(pkt, AliveTestMethods::Icmp),
            Icmpv6Types::NeighborAdvert => return make_alive_host_ctl(pkt, AliveTestMethods::Arp),
            _ => {}
        }
    }
    if pkt.get_next_header() == IpNextHeaderProtocols::Tcp {
        let tcp_packet = TcpPacket::new(&packet[L2_FRAME_OFFSET + FIX_IPV6_HEADER_LENGTH..])
            .ok_or(AliveTestError::CreateTcpPacketFromWrongBufferSize(
                packet[L2_FRAME_OFFSET + FIX_IPV6_HEADER_LENGTH..].len() as i64,
            ))?;
        if tcp_packet.get_destination() == FILTER_PORT {
            return Ok(Some(AliveHostInfo {
                ip: pkt.get_source().to_string(),
                detection_method: AliveTestMethods::TcpSyn,
            }));
        }
    }
    Ok(None)
}

fn process_arp_frame(frame: &[u8]) -> Result<Option<AliveHostInfo>, AliveTestError> {
    let arp = ArpPacket::new(&frame[L2_FRAME_OFFSET..]).ok_or(
        AliveTestError::CreateIpPacketFromWrongBufferSize(frame.len() as i64),
    )?;
    if arp.get_operation() == ArpOperations::Reply {
        return Ok(Some(AliveHostInfo {
            ip: arp.get_sender_proto_addr().to_string(),
            detection_method: AliveTestMethods::Arp,
        }));
    }
    Ok(None)
}

fn process_packet(packet: &[u8]) -> Result<Option<AliveHostInfo>, AliveTestError> {
    if packet.len() <= MIN_ALLOWED_PACKET_LEN {
        return Err(AliveTestError::WrongPacketLength);
    };

    // 2 last bytes in the data link layer of ether2 is the ether type (the protocol contained in the payload)
    let ether_type = &packet[14..16];
    let ether_type = EtherTypes::try_from(ether_type)?;
    match ether_type {
        EtherTypes::EtherTypeIpv4 => process_ipv4_packet(packet),
        EtherTypes::EtherTypeIpv6 => process_ipv6_packet(packet),
        EtherTypes::EtherTypeArp => process_arp_frame(packet),
    }
}

pub struct Scanner {
    target: HashSet<Host>,
    methods: Vec<AliveTestMethods>,
    timeout: Option<u64>,
}

async fn capture_task(
    capture_inactive: Capture<Inactive>,
    mut rx_ctl: Receiver<AliveTestCtlStop>,
    tx_msg: Sender<AliveHostInfo>,
    tx_ready: oneshot::Sender<()>,
) -> Result<(), AliveTestError> {
    let mut stream = pkt_stream(capture_inactive).expect("Failed to create stream");
    tx_ready.send(()).unwrap();
    tracing::debug!("Start capture loop");

    loop {
        tokio::select! {
            packet = stream.next() => { // packet is Option<Result<Box>>
                if let Some(Ok(data)) = packet && let Ok(Some(alive_host)) = process_packet(&data) {
                    tx_msg.send(alive_host).await.unwrap()
                }
            },
            ctl = rx_ctl.recv() => {
                if let Some(AliveTestCtlStop) = ctl {
                    break;
                };
            },
        }
    }
    tracing::debug!("leaving the capture thread");
    Ok(())
}

fn get_host_discovery_ipv6_net(
    methods: &[AliveTestMethods],
    target: &HashSet<String>,
) -> Option<Result<Ipv6Cidr, AliveTestError>> {
    if methods.contains(&AliveTestMethods::HostDiscoveryIpv6) {
        if let Some(t) = target.iter().next()
            && target.len() == 1
        {
            return Some(
                Ipv6Cidr::from_str(t)
                    .map_err(|e| AliveTestError::InvalidDestinationAddr(e.to_string())),
            );
        } else {
            tracing::warn!("Only one IPv6 network address is allowed for host discovery");
            return Some(Err(AliveTestError::InvalidDestinationAddr(
                target.iter().next().unwrap().to_string(),
            )));
        }
    }
    None
}

async fn send_task(
    methods: Vec<AliveTestMethods>,
    target: HashSet<String>,
    timeout: u64,
    tx_ctl: Sender<AliveTestCtlStop>,
) -> Result<(), AliveTestError> {
    let mut count = 0;
    match get_host_discovery_ipv6_net(&methods, &target) {
        Some(Ok(dst)) => {
            let icmp = forge_icmp_v6_for_host_discovery(dst)?;
            send_v6_packet(icmp)?;
            tracing::info!("Started host discovery against {}", dst);
            sleep(Duration::from_millis(timeout)).await;
            // Send only returns error if the receiver is closed, which only happens when it panics.
            tx_ctl.send(AliveTestCtlStop).await.unwrap();
            return Ok(());
        }
        Some(Err(e)) => {
            tx_ctl.send(AliveTestCtlStop).await.unwrap();
            return Err(e);
        }
        None => {}
    };

    let target: HashSet<IpAddr> = target
        .into_iter()
        .map(|val| {
            val.parse::<IpAddr>()
                .map_err(|e| AliveTestError::InvalidDestinationAddr(e.to_string()))
        })
        .collect::<Result<_, _>>()?;

    if methods.contains(&AliveTestMethods::Icmp) {
        for t in target.iter() {
            count += 1;
            match t {
                IpAddr::V4(ipv4) => {
                    let icmp = forge_icmp_v4(*ipv4);
                    send_v4_packet(icmp)?;
                }
                IpAddr::V6(ipv6) => {
                    let icmp = forge_icmp_v6(*ipv6)?;
                    send_v6_packet(icmp)?;
                }
            }
        }
    }
    if methods.contains(&AliveTestMethods::TcpSyn) {
        for t in target.iter() {
            for port in DEFAULT_PORT_LIST.iter() {
                count += 1;
                match t {
                    IpAddr::V4(ipv4) => {
                        let tcp =
                            forge_tcp_ping_ipv4(*ipv4, port, pnet::packet::tcp::TcpFlags::SYN)?;
                        send_v4_packet(tcp)?;
                    }
                    IpAddr::V6(ipv6) => {
                        let tcp =
                            forge_tcp_ping_ipv6(*ipv6, port, pnet::packet::tcp::TcpFlags::SYN)?;
                        send_v6_packet(tcp)?;
                    }
                };
            }
        }
    }
    if methods.contains(&AliveTestMethods::TcpAck) {
        for t in target.iter() {
            for port in DEFAULT_PORT_LIST.iter() {
                count += 1;
                match t {
                    IpAddr::V4(ipv4) => {
                        let tcp =
                            forge_tcp_ping_ipv4(*ipv4, port, pnet::packet::tcp::TcpFlags::ACK)?;
                        send_v4_packet(tcp)?;
                    }
                    IpAddr::V6(ipv6) => {
                        let tcp =
                            forge_tcp_ping_ipv6(*ipv6, port, pnet::packet::tcp::TcpFlags::ACK)?;
                        send_v6_packet(tcp)?;
                    }
                };
            }
        }
    }
    if methods.contains(&AliveTestMethods::Arp) {
        for t in target.iter() {
            count += 1;
            match t {
                IpAddr::V4(ipv4) => {
                    forge_arp_request(*ipv4)?;
                }
                IpAddr::V6(ipv6) => {
                    let ndp = forge_neighbor_solicit(*ipv6)?;
                    send_v6_packet(ndp)?;
                }
            };
        }
    }

    tracing::debug!("Finished sending {count} packets");
    sleep(Duration::from_millis(timeout)).await;
    // Send only returns error if the receiver is closed, which only happens when it panics.
    tx_ctl.send(AliveTestCtlStop).await.unwrap();
    Ok(())
}

impl Scanner {
    pub fn new(
        target: HashSet<Host>,
        methods: Vec<AliveTestMethods>,
        timeout: Option<u64>,
    ) -> Self {
        Self {
            target,
            methods,
            timeout,
        }
    }

    pub async fn run_alive_test(&self) -> Result<HashSet<String>, AliveTestError> {
        self.run_alive_test_streaming(None).await
    }

    pub async fn run_alive_test_streaming(
        &self,
        notify: Option<Sender<Host>>,
    ) -> Result<HashSet<String>, AliveTestError> {
        let mut alive = HashSet::<String>::new();
        if self.methods.contains(&AliveTestMethods::ConsiderAlive) || self.methods.is_empty() {
            for t in self.target.iter() {
                alive.insert(t.clone());
                println!("{t} via {}", AliveTestMethods::ConsiderAlive);
                if let Some(tx) = &notify {
                    // if there is no receiver, we just stop here.
                    if tx.send(t.clone()).await.is_err() {
                        break;
                    }
                }
            }
            return Ok(alive);
        };

        let capture_inactive = Capture::from_device("any")
            .map_err(|e| AliveTestError::NoValidInterface(e.to_string()))?;
        let trgt = self.target.clone();
        let (tx_ctl, rx_ctl): (Sender<AliveTestCtlStop>, Receiver<AliveTestCtlStop>) =
            mpsc::channel(1024);
        let (tx_msg, mut rx_msg): (Sender<AliveHostInfo>, Receiver<AliveHostInfo>) =
            mpsc::channel(1024);

        // for signaling when the capture is ready.
        let (tx_ready, rx_ready) = oneshot::channel();
        let capture_handle = tokio::spawn(capture_task(capture_inactive, rx_ctl, tx_msg, tx_ready));

        rx_ready
            .await
            .map_err(|_| AliveTestError::NoValidInterface("capture task exited early".into()))?;

        let timeout = self.timeout.unwrap_or((DEFAULT_TIMEOUT * 1000) as u64);
        let methods_c = self.methods.clone();
        let send_handle = tokio::spawn(send_task(methods_c, trgt, timeout, tx_ctl));

        while let Some(alivehost) = rx_msg.recv().await {
            let newly_found = if self.target.contains(&alivehost.ip)
                && !alive.contains(&alivehost.ip)
            {
                Some((alivehost.ip.clone(), alivehost.detection_method.clone()))
            } else if let Some(Ok(dst)) = get_host_discovery_ipv6_net(&self.methods, &self.target)
                && dst.contains(
                    &alivehost
                        .ip
                        .parse::<std::net::Ipv6Addr>()
                        .expect("IPv6 address"),
                )
            {
                Some((alivehost.ip.clone(), alivehost.detection_method.clone()))
            } else {
                None
            };

            if let Some((host, method)) = newly_found {
                if let Some(tx) = &notify {
                    tx.send(host).await.unwrap();
                } else {
                    println!("{} via {:?}", host, method);
                }
                alive.insert(alivehost.ip.clone());
            }
        }

        send_handle.await.unwrap().unwrap();
        capture_handle.await.unwrap().unwrap();

        Ok(alive)
    }
}

#[cfg(test)]
mod ipv4_header_len_tests {
    use super::*;

    /// 16 byte cooked (SLL) header + 24 bytes of IPv4 data = 40 bytes total.
    fn short_ipv4_frame(ihl: u8, proto: u8) -> Vec<u8> {
        let mut p = vec![0u8; L2_FRAME_OFFSET + 24];
        p[14] = 0x08; // ethertype IPv4
        p[15] = 0x00;
        p[L2_FRAME_OFFSET] = 0x40 | (ihl & 0x0f); // version 4 + IHL
        p[L2_FRAME_OFFSET + 9] = proto;
        p
    }

    #[test]
    fn oversized_ihl_is_rejected_without_panic() {
        // IHL=15 -> offset 16 + 60 = 76 > 40: panicked before the fix
        for proto in [1u8 /* ICMP */, 6 /* TCP */] {
            assert!(process_packet(&short_ipv4_frame(15, proto)).is_err());
        }
    }

    #[test]
    fn undersized_ihl_is_rejected() {
        assert!(process_packet(&short_ipv4_frame(2, 6)).is_err());
    }
}
