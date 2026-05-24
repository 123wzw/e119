use crate::error::{DnsError, Result};
use crate::name::DomainName;
use crate::rdata::RData;
use num_enum::TryFromPrimitive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, TryFromPrimitive)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    OPT = 41,
    AXFR = 252,
    ALL = 255,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, TryFromPrimitive)]
#[repr(u16)]
pub enum RecordClass {
    IN = 1,
    CS = 2,
    CH = 3,
    HS = 4,
    ANY = 255,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: DomainName,
    pub rtype: RecordType,
    pub rclass: RecordClass,
    pub ttl: u32,
    pub rdata: RData,
}

impl DnsRecord {
    pub fn parse(data: &[u8], offset: usize) -> Result<(Self, usize)> {
        let (name, mut pos) = DomainName::parse(data, offset)?;

        if pos + 10 > data.len() {
            return Err(DnsError::MessageTooShort);
        }

        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let rclass = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let ttl = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let rdlen = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;

        if pos + rdlen as usize > data.len() {
            return Err(DnsError::MessageTooShort);
        }

        let rtype = RecordType::try_from(rtype).map_err(|_| DnsError::InvalidRecordType(rtype))?;
        let rclass = RecordClass::try_from(rclass).map_err(|_| DnsError::InvalidRecordClass(rclass))?;
        let rdata = RData::parse(rtype, data, pos, rdlen as usize)?;
        pos += rdlen as usize;

        Ok((
            Self {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            },
            pos,
        ))
    }

    pub fn write(&self, data: &mut [u8], offset: usize) -> Result<usize> {
        let mut pos = self.name.write(data, offset)?;

        let rdata_bytes = self.rdata.to_bytes();
        let rdlen = rdata_bytes.len();

        if pos + 10 + rdlen > data.len() {
            return Err(DnsError::MessageTooShort);
        }

        data[pos..pos + 2].copy_from_slice(&(self.rtype as u16).to_be_bytes());
        pos += 2;
        data[pos..pos + 2].copy_from_slice(&(self.rclass as u16).to_be_bytes());
        pos += 2;
        data[pos..pos + 4].copy_from_slice(&self.ttl.to_be_bytes());
        pos += 4;
        data[pos..pos + 2].copy_from_slice(&(rdlen as u16).to_be_bytes());
        pos += 2;
        data[pos..pos + rdlen].copy_from_slice(&rdata_bytes);
        pos += rdlen;

        Ok(pos)
    }

    pub fn len(&self) -> usize {
        self.name.len() + 10 + self.rdata.len()
    }
}
