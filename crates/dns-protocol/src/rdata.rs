use crate::error::{DnsError, Result};
use crate::name::DomainName;
use crate::record::RecordType;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    CNAME(DomainName),
    NS(DomainName),
    PTR(DomainName),
    MX { preference: u16, exchange: DomainName },
    TXT(Vec<String>),
    SOA {
        mname: DomainName,
        rname: DomainName,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: DomainName,
    },
    Unknown(Vec<u8>),
}

impl RData {
    pub fn parse(rtype: RecordType, data: &[u8], offset: usize, len: usize) -> Result<Self> {
        match rtype {
            RecordType::A => {
                if len != 4 {
                    return Ok(Self::Unknown(data[offset..offset + len].to_vec()));
                }
                let ip = Ipv4Addr::new(data[offset], data[offset + 1], data[offset + 2], data[offset + 3]);
                Ok(Self::A(ip))
            }
            RecordType::AAAA => {
                if len != 16 {
                    return Ok(Self::Unknown(data[offset..offset + len].to_vec()));
                }
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&data[offset..offset + 16]);
                Ok(Self::AAAA(Ipv6Addr::from(bytes)))
            }
            RecordType::CNAME => {
                let (name, _) = DomainName::parse(data, offset)?;
                Ok(Self::CNAME(name))
            }
            RecordType::NS => {
                let (name, _) = DomainName::parse(data, offset)?;
                Ok(Self::NS(name))
            }
            RecordType::PTR => {
                let (name, _) = DomainName::parse(data, offset)?;
                Ok(Self::PTR(name))
            }
            RecordType::MX => {
                let mut pos = offset;
                if pos + 2 > offset + len {
                    return Err(DnsError::MessageTooShort);
                }
                let preference = u16::from_be_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let (exchange, _) = DomainName::parse(data, pos)?;
                Ok(Self::MX { preference, exchange })
            }
            RecordType::TXT => {
                let mut pos = offset;
                let end = offset + len;
                let mut parts = Vec::new();
                while pos < end {
                    let part_len = data[pos] as usize;
                    pos += 1;
                    if pos + part_len > end {
                        return Err(DnsError::MessageTooShort);
                    }
                    let part = String::from_utf8(data[pos..pos + part_len].to_vec())?;
                    parts.push(part);
                    pos += part_len;
                }
                Ok(Self::TXT(parts))
            }
            RecordType::SOA => {
                let (mname, pos) = DomainName::parse(data, offset)?;
                let (rname, mut pos) = DomainName::parse(data, pos)?;
                if pos + 20 > offset + len {
                    return Err(DnsError::MessageTooShort);
                }
                let serial = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                let refresh = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                let retry = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                let expire = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                let minimum = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                Ok(Self::SOA {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                })
            }
            RecordType::SRV => {
                let mut pos = offset;
                if pos + 6 > offset + len {
                    return Err(DnsError::MessageTooShort);
                }
                let priority = u16::from_be_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let weight = u16::from_be_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let port = u16::from_be_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let (target, _) = DomainName::parse(data, pos)?;
                Ok(Self::SRV {
                    priority,
                    weight,
                    port,
                    target,
                })
            }
            _ => Ok(Self::Unknown(data[offset..offset + len].to_vec())),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::A(ip) => ip.octets().to_vec(),
            Self::AAAA(ip) => ip.octets().to_vec(),
            Self::CNAME(name) | Self::NS(name) | Self::PTR(name) => {
                let mut buf = vec![0u8; 512];
                if let Ok(len) = name.write(&mut buf, 0) {
                    buf.truncate(len);
                }
                buf
            }
            Self::MX { preference, exchange } => {
                let mut buf = preference.to_be_bytes().to_vec();
                let mut name_buf = vec![0u8; 512];
                if let Ok(len) = exchange.write(&mut name_buf, 0) {
                    buf.extend_from_slice(&name_buf[..len]);
                }
                buf
            }
            Self::TXT(parts) => {
                let mut buf = Vec::new();
                for part in parts {
                    buf.push(part.len() as u8);
                    buf.extend_from_slice(part.as_bytes());
                }
                buf
            }
            Self::SOA {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                let mut buf = Vec::new();
                let mut name_buf = vec![0u8; 512];
                if let Ok(len) = mname.write(&mut name_buf, 0) {
                    buf.extend_from_slice(&name_buf[..len]);
                }
                if let Ok(len) = rname.write(&mut name_buf, 0) {
                    buf.extend_from_slice(&name_buf[..len]);
                }
                buf.extend_from_slice(&serial.to_be_bytes());
                buf.extend_from_slice(&refresh.to_be_bytes());
                buf.extend_from_slice(&retry.to_be_bytes());
                buf.extend_from_slice(&expire.to_be_bytes());
                buf.extend_from_slice(&minimum.to_be_bytes());
                buf
            }
            Self::SRV {
                priority,
                weight,
                port,
                target,
            } => {
                let mut buf = Vec::new();
                buf.extend_from_slice(&priority.to_be_bytes());
                buf.extend_from_slice(&weight.to_be_bytes());
                buf.extend_from_slice(&port.to_be_bytes());
                let mut name_buf = vec![0u8; 512];
                if let Ok(len) = target.write(&mut name_buf, 0) {
                    buf.extend_from_slice(&name_buf[..len]);
                }
                buf
            }
            Self::Unknown(data) => data.clone(),
        }
    }

    pub fn len(&self) -> usize {
        self.to_bytes().len()
    }
}
