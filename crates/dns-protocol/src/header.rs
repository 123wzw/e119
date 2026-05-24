use crate::error::{DnsError, Result};
use num_enum::TryFromPrimitive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum Opcode {
    Query = 0,
    IQuery = 1,
    Status = 2,
    Notify = 4,
    Update = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum ResponseCode {
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5,
    YXDomain = 6,
    YXRRSet = 7,
    NXRRSet = 8,
    NotAuth = 9,
    NotZone = 10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsFlags {
    pub qr: bool,
    pub opcode: Opcode,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: u8,
    pub rcode: ResponseCode,
}

impl Default for DnsFlags {
    fn default() -> Self {
        Self {
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            z: 0,
            rcode: ResponseCode::NoError,
        }
    }
}

impl DnsFlags {
    pub fn from_bits(bits: u16) -> Result<Self> {
        let qr = (bits >> 15) != 0;
        let opcode = ((bits >> 11) & 0x0F) as u8;
        let aa = ((bits >> 10) & 0x01) != 0;
        let tc = ((bits >> 9) & 0x01) != 0;
        let rd = ((bits >> 8) & 0x01) != 0;
        let ra = ((bits >> 7) & 0x01) != 0;
        let z = ((bits >> 4) & 0x07) as u8;
        let rcode = (bits & 0x0F) as u8;

        Ok(Self {
            qr,
            opcode: Opcode::try_from(opcode).map_err(|_| DnsError::InvalidOpcode(opcode))?,
            aa,
            tc,
            rd,
            ra,
            z,
            rcode: ResponseCode::try_from(rcode).map_err(|_| DnsError::InvalidResponseCode(rcode))?,
        })
    }

    pub fn to_bits(self) -> u16 {
        let mut bits = 0;
        bits |= (self.qr as u16) << 15;
        bits |= (self.opcode as u16) << 11;
        bits |= (self.aa as u16) << 10;
        bits |= (self.tc as u16) << 9;
        bits |= (self.rd as u16) << 8;
        bits |= (self.ra as u16) << 7;
        bits |= (self.z as u16) << 4;
        bits |= self.rcode as u16;
        bits
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: DnsFlags,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub const SIZE: usize = 12;

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < Self::SIZE {
            return Err(DnsError::MessageTooShort);
        }

        Ok(Self {
            id: u16::from_be_bytes([data[0], data[1]]),
            flags: DnsFlags::from_bits(u16::from_be_bytes([data[2], data[3]]))?,
            qdcount: u16::from_be_bytes([data[4], data[5]]),
            ancount: u16::from_be_bytes([data[6], data[7]]),
            nscount: u16::from_be_bytes([data[8], data[9]]),
            arcount: u16::from_be_bytes([data[10], data[11]]),
        })
    }

    pub fn write(&self, buf: &mut [u8]) -> Result<()> {
        if buf.len() < Self::SIZE {
            return Err(DnsError::MessageTooShort);
        }

        buf[0..2].copy_from_slice(&self.id.to_be_bytes());
        buf[2..4].copy_from_slice(&self.flags.to_bits().to_be_bytes());
        buf[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        buf[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        buf[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        buf[10..12].copy_from_slice(&self.arcount.to_be_bytes());

        Ok(())
    }
}
