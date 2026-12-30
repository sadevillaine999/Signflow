use rootcause::prelude::*;

pub const MUX_PROTO_VERSION: u32 = 0;
pub const MUX_PROTO_CONTROL: u32 = 1;
pub const MUX_PROTO_SETUP: u32 = 2;
pub const MUX_PROTO_TCP: u32 = 6;
pub const MUX_V2_MAGIC: u32 = 0xfeed_face;
pub const MUX_V1_HEADER_LEN: usize = 8;
pub const MUX_V2_HEADER_LEN: usize = 16;
pub const TCP_HEADER_LEN: usize = 20;
pub const USB_MTU: usize = 3 * 16384;
pub const DEV_MRU: usize = 65_536;
pub const MAX_TCP_PAYLOAD: usize = USB_MTU - MUX_V2_HEADER_LEN - TCP_HEADER_LEN;
pub const TH_FIN: u8 = 0x01;
pub const TH_SYN: u8 = 0x02;
pub const TH_RST: u8 = 0x04;
#[cfg(test)]
pub const TH_PSH: u8 = 0x08;
pub const TH_ACK: u8 = 0x10;
pub const CONN_RX_WINDOW: u32 = 131_072;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

impl TcpHeader {
    pub fn window_bytes(&self) -> u32 {
        u32::from(self.window) << 8
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sport.to_be_bytes());
        out.extend_from_slice(&self.dport.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.push(self.data_offset);
        out.push(self.flags);
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.urgent_ptr.to_be_bytes());
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), Report> {
        if bytes.len() < TCP_HEADER_LEN {
            bail!("truncated TCP header");
        }
        let data_offset = bytes[12];
        let hdr_len = usize::from(data_offset >> 4) * 4;
        if hdr_len < TCP_HEADER_LEN || hdr_len > bytes.len() {
            bail!("invalid TCP data offset");
        }
        let hdr = Self {
            sport: u16::from_be_bytes([bytes[0], bytes[1]]),
            dport: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ack: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            data_offset,
            flags: bytes[13],
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
            checksum: u16::from_be_bytes([bytes[16], bytes[17]]),
            urgent_ptr: u16::from_be_bytes([bytes[18], bytes[19]]),
        };
        Ok((hdr, hdr_len))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MuxPacket {
    Version {
        major: u32,
        minor: u32,
        padding: u32,
    },
    Setup {
        tx_seq: u16,
        rx_seq: u16,
        payload: Vec<u8>,
    },
    Control {
        tx_seq: u16,
        rx_seq: u16,
        payload: Vec<u8>,
    },
    Tcp {
        tx_seq: u16,
        rx_seq: u16,
        header: TcpHeader,
        payload: Vec<u8>,
    },
}

fn push_v2_header(out: &mut Vec<u8>, proto: u32, total_len: usize, tx_seq: u16, rx_seq: u16) {
    out.extend_from_slice(&proto.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&MUX_V2_MAGIC.to_be_bytes());
    out.extend_from_slice(&tx_seq.to_be_bytes());
    out.extend_from_slice(&rx_seq.to_be_bytes());
}

impl MuxPacket {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Version {
                major,
                minor,
                padding,
            } => {
                let mut out = Vec::with_capacity(MUX_V1_HEADER_LEN + 12);
                out.extend_from_slice(&MUX_PROTO_VERSION.to_be_bytes());
                out.extend_from_slice(&((MUX_V1_HEADER_LEN + 12) as u32).to_be_bytes());
                out.extend_from_slice(&major.to_be_bytes());
                out.extend_from_slice(&minor.to_be_bytes());
                out.extend_from_slice(&padding.to_be_bytes());
                out
            }
            Self::Setup {
                tx_seq,
                rx_seq,
                payload,
            } => {
                let total = MUX_V2_HEADER_LEN + payload.len();
                let mut out = Vec::with_capacity(total);
                push_v2_header(&mut out, MUX_PROTO_SETUP, total, *tx_seq, *rx_seq);
                out.extend_from_slice(payload);
                out
            }
            Self::Control {
                tx_seq,
                rx_seq,
                payload,
            } => {
                let total = MUX_V2_HEADER_LEN + payload.len();
                let mut out = Vec::with_capacity(total);
                push_v2_header(&mut out, MUX_PROTO_CONTROL, total, *tx_seq, *rx_seq);
                out.extend_from_slice(payload);
                out
            }
            Self::Tcp {
                tx_seq,
                rx_seq,
                header,
                payload,
            } => {
                let total = MUX_V2_HEADER_LEN + TCP_HEADER_LEN + payload.len();
                let mut out = Vec::with_capacity(total);
                push_v2_header(&mut out, MUX_PROTO_TCP, total, *tx_seq, *rx_seq);
                header.encode_into(&mut out);
                out.extend_from_slice(payload);
                out
            }
        }
    }
}

#[derive(Default)]
pub struct MuxDecoder {
    buf: Vec<u8>,
}

impl MuxDecoder {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<MuxPacket>, Report> {
        if self.buf.len().saturating_add(chunk.len()) > DEV_MRU * 4 {
            self.buf.clear();
            bail!("usb mux rx buffer overflow");
        }
        self.buf.extend_from_slice(chunk);

        let mut packets = Vec::new();
        let mut pos = 0usize;
        while self.buf.len().saturating_sub(pos) >= MUX_V1_HEADER_LEN {
            let slice = &self.buf[pos..];
            let proto = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            let total_len = u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]) as usize;
            let min_len = match proto {
                MUX_PROTO_VERSION => MUX_V1_HEADER_LEN + 12,
                MUX_PROTO_CONTROL | MUX_PROTO_SETUP => MUX_V2_HEADER_LEN,
                MUX_PROTO_TCP => MUX_V2_HEADER_LEN + TCP_HEADER_LEN,
                _ => {
                    self.buf.clear();
                    bail!("unknown usb mux protocol {proto}");
                }
            };
            if total_len < min_len || total_len > DEV_MRU {
                self.buf.clear();
                bail!("invalid usb mux packet length {total_len}");
            }
            if slice.len() < total_len {
                break;
            }
            let frame = &slice[..total_len];
            let pkt = match proto {
                MUX_PROTO_VERSION => MuxPacket::Version {
                    major: u32::from_be_bytes([frame[8], frame[9], frame[10], frame[11]]),
                    minor: u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]),
                    padding: u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]),
                },
                MUX_PROTO_SETUP | MUX_PROTO_CONTROL | MUX_PROTO_TCP => {
                    let magic = u32::from_be_bytes([frame[8], frame[9], frame[10], frame[11]]);
                    if magic != MUX_V2_MAGIC {
                        self.buf.clear();
                        bail!("invalid usb mux v2 magic 0x{magic:08x}");
                    }
                    let tx_seq = u16::from_be_bytes([frame[12], frame[13]]);
                    let rx_seq = u16::from_be_bytes([frame[14], frame[15]]);
                    match proto {
                        MUX_PROTO_SETUP => MuxPacket::Setup {
                            tx_seq,
                            rx_seq,
                            payload: frame[MUX_V2_HEADER_LEN..].to_vec(),
                        },
                        MUX_PROTO_CONTROL => MuxPacket::Control {
                            tx_seq,
                            rx_seq,
                            payload: frame[MUX_V2_HEADER_LEN..].to_vec(),
                        },
                        MUX_PROTO_TCP => {
                            let (header, tcp_len) = TcpHeader::decode(&frame[MUX_V2_HEADER_LEN..])?;
                            let payload_start = MUX_V2_HEADER_LEN + tcp_len;
                            MuxPacket::Tcp {
                                tx_seq,
                                rx_seq,
                                header,
                                payload: frame[payload_start..].to_vec(),
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                _ => unreachable!(),
            };
            packets.push(pkt);
            pos += total_len;
        }
        if pos > 0 {
            self.buf.drain(..pos);
        }
        Ok(packets)
    }
}

pub fn normalize_usb_serial_to_udid(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    if trimmed.len() == 24 && !trimmed.contains('-') {
        return Some(format!("{}-{}", &trimmed[..8], &trimmed[8..]));
    }
    Some(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h1_usb_mux_wire_codec_handles_v1_v2_tcp_options_and_fragmented_reads() {
        let ver = MuxPacket::Version {
            major: 2,
            minor: 0,
            padding: 0,
        };
        let setup = MuxPacket::Setup {
            tx_seq: 0,
            rx_seq: 0xFFFF,
            payload: vec![0x07],
        };
        let tcp = MuxPacket::Tcp {
            tx_seq: 7,
            rx_seq: 3,
            header: TcpHeader {
                sport: 12,
                dport: 62078,
                seq: 100,
                ack: 200,
                data_offset: 0x50,
                flags: TH_ACK | TH_PSH,
                window: (CONN_RX_WINDOW >> 8) as u16,
                checksum: 0,
                urgent_ptr: 0,
            },
            payload: b"hello-iphone".to_vec(),
        };

        let mut combined = Vec::new();
        let ver_bytes = ver.encode();
        assert_eq!(ver_bytes.len(), 20);
        combined.extend_from_slice(&ver_bytes);
        let setup_bytes = setup.encode();
        assert_eq!(setup_bytes.len(), 17);
        assert_eq!(
            u32::from_be_bytes(setup_bytes[8..12].try_into().unwrap()),
            MUX_V2_MAGIC
        );
        combined.extend_from_slice(&setup_bytes);
        let tcp_bytes = tcp.encode();
        assert_eq!(tcp_bytes.len(), MUX_V2_HEADER_LEN + TCP_HEADER_LEN + 12);
        combined.extend_from_slice(&tcp_bytes);

        let mut dec = MuxDecoder::default();
        let mut decoded = Vec::new();
        for chunk in combined.chunks(5) {
            decoded.extend(dec.push(chunk).expect("fragmented chunk decode"));
        }
        assert_eq!(decoded, vec![ver, setup, tcp]);

        // TCP header with 8 bytes of options (data_offset = 7 * 4 = 28) must advance payload cleanly.
        let mut opted = Vec::new();
        let opt_payload = b"XYZ";
        let total = (MUX_V2_HEADER_LEN + 28 + opt_payload.len()) as u32;
        opted.extend_from_slice(&MUX_PROTO_TCP.to_be_bytes());
        opted.extend_from_slice(&total.to_be_bytes());
        opted.extend_from_slice(&MUX_V2_MAGIC.to_be_bytes());
        opted.extend_from_slice(&1u16.to_be_bytes());
        opted.extend_from_slice(&2u16.to_be_bytes());
        opted.extend_from_slice(&10u16.to_be_bytes());
        opted.extend_from_slice(&62078u16.to_be_bytes());
        opted.extend_from_slice(&5u32.to_be_bytes());
        opted.extend_from_slice(&6u32.to_be_bytes());
        opted.push(0x70);
        opted.push(TH_ACK);
        opted.extend_from_slice(&512u16.to_be_bytes());
        opted.extend_from_slice(&0u32.to_be_bytes());
        opted.extend_from_slice(&[0xAA; 8]);
        opted.extend_from_slice(opt_payload);
        let mut d2 = MuxDecoder::default();
        let out = d2.push(&opted).unwrap();
        assert_eq!(out.len(), 1);
        match &out[0] {
            MuxPacket::Tcp { payload, .. } => assert_eq!(payload, opt_payload),
            other => panic!("unexpected packet: {other:?}"),
        }

        // Oversized mux length > DEV_MRU must fail cleanly without panicking.
        let mut bad = [0u8; 16];
        bad[0..4].copy_from_slice(&MUX_PROTO_TCP.to_be_bytes());
        bad[4..8].copy_from_slice(&((DEV_MRU as u32) + 1).to_be_bytes());
        bad[8..12].copy_from_slice(&MUX_V2_MAGIC.to_be_bytes());
        assert!(MuxDecoder::default().push(&bad).is_err());
    }

    #[test]
    fn h2_usb_serial_normalization_formats_24_char_and_rejects_invalid() {
        assert_eq!(
            normalize_usb_serial_to_udid("000080300018091636D8802E\0"),
            Some("00008030-0018091636D8802E".to_owned())
        );
        assert_eq!(
            normalize_usb_serial_to_udid("00008030-0018091636D8802E"),
            Some("00008030-0018091636D8802E".to_owned())
        );
        let legacy40 = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344";
        assert_eq!(
            normalize_usb_serial_to_udid(legacy40),
            Some(legacy40.to_owned())
        );
        assert_eq!(normalize_usb_serial_to_udid(""), None);
        assert_eq!(normalize_usb_serial_to_udid("../bad"), None);
    }
}
