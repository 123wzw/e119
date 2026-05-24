use crate::error::{DnsError, Result};
use crate::name::DomainName;
use crate::record::{RecordClass, RecordType};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    pub name: DomainName,
    pub qtype: RecordType,
    pub qclass: RecordClass,
}

impl DnsQuestion {
    pub fn new(name: DomainName, qtype: RecordType, qclass: RecordClass) -> Self {
        Self { name, qtype, qclass }
    }

    pub fn parse(data: &[u8], offset: usize) -> Result<(Self, usize)> {
        let (name, mut pos) = DomainName::parse(data, offset)?;

        if pos + 4 > data.len() {
            return Err(DnsError::MessageTooShort);
        }

        let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let qclass = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;

        let qtype = RecordType::try_from(qtype).map_err(|_| DnsError::InvalidRecordType(qtype))?;
        let qclass = RecordClass::try_from(qclass).map_err(|_| DnsError::InvalidRecordClass(qclass))?;

        Ok((Self { name, qtype, qclass }, pos))
    }

    pub fn write(&self, data: &mut [u8], offset: usize) -> Result<usize> {
        let mut pos = self.name.write(data, offset)?;

        if pos + 4 > data.len() {
            return Err(DnsError::MessageTooShort);
        }

        data[pos..pos + 2].copy_from_slice(&(self.qtype as u16).to_be_bytes());
        pos += 2;
        data[pos..pos + 2].copy_from_slice(&(self.qclass as u16).to_be_bytes());
        pos += 2;

        Ok(pos)
    }

    pub fn len(&self) -> usize {
        self.name.len() + 4
    }
}
