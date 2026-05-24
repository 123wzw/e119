use crate::error::{DnsError, Result};
use crate::header::{DnsHeader, DnsFlags, Opcode, ResponseCode};
use crate::question::DnsQuestion;
use crate::record::DnsRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    pub fn new() -> Self {
        Self {
            header: DnsHeader::default(),
            questions: Vec::new(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn query(id: u16, question: DnsQuestion) -> Self {
        let mut msg = Self::new();
        msg.header.id = id;
        msg.header.flags = DnsFlags {
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            z: 0,
            rcode: ResponseCode::NoError,
        };
        msg.header.qdcount = 1;
        msg.questions.push(question);
        msg
    }

    pub fn response_to(query: &Self) -> Self {
        let mut msg = Self::new();
        msg.header.id = query.header.id;
        msg.header.flags = DnsFlags {
            qr: true,
            opcode: query.header.flags.opcode,
            aa: false,
            tc: false,
            rd: query.header.flags.rd,
            ra: true,
            z: 0,
            rcode: ResponseCode::NoError,
        };
        msg.header.qdcount = query.header.qdcount;
        msg.questions = query.questions.clone();
        msg
    }

    pub fn set_rcode(&mut self, rcode: ResponseCode) {
        self.header.flags.rcode = rcode;
    }

    pub fn add_answer(&mut self, record: DnsRecord) {
        self.answers.push(record);
        self.header.ancount = self.answers.len() as u16;
    }

    pub fn add_authority(&mut self, record: DnsRecord) {
        self.authorities.push(record);
        self.header.nscount = self.authorities.len() as u16;
    }

    pub fn add_additional(&mut self, record: DnsRecord) {
        self.additionals.push(record);
        self.header.arcount = self.additionals.len() as u16;
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let header = DnsHeader::parse(data)?;
        let mut pos = DnsHeader::SIZE;

        let mut questions = Vec::with_capacity(header.qdcount as usize);
        for _ in 0..header.qdcount {
            let (question, new_pos) = DnsQuestion::parse(data, pos)?;
            questions.push(question);
            pos = new_pos;
        }

        let mut answers = Vec::with_capacity(header.ancount as usize);
        for _ in 0..header.ancount {
            let (record, new_pos) = DnsRecord::parse(data, pos)?;
            answers.push(record);
            pos = new_pos;
        }

        let mut authorities = Vec::with_capacity(header.nscount as usize);
        for _ in 0..header.nscount {
            let (record, new_pos) = DnsRecord::parse(data, pos)?;
            authorities.push(record);
            pos = new_pos;
        }

        let mut additionals = Vec::with_capacity(header.arcount as usize);
        for _ in 0..header.arcount {
            let (record, new_pos) = DnsRecord::parse(data, pos)?;
            additionals.push(record);
            pos = new_pos;
        }

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 512 + self.len()];
        let len = self.write(&mut buf, 0)?;
        buf.truncate(len);
        Ok(buf)
    }

    pub fn write(&self, data: &mut [u8], offset: usize) -> Result<usize> {
        self.header.write(data)?;
        let mut pos = DnsHeader::SIZE;

        for question in &self.questions {
            pos = question.write(data, pos)?;
        }

        for answer in &self.answers {
            pos = answer.write(data, pos)?;
        }

        for authority in &self.authorities {
            pos = authority.write(data, pos)?;
        }

        for additional in &self.additionals {
            pos = additional.write(data, pos)?;
        }

        Ok(pos)
    }

    pub fn len(&self) -> usize {
        DnsHeader::SIZE
            + self.questions.iter().map(|q| q.len()).sum::<usize>()
            + self.answers.iter().map(|r| r.len()).sum::<usize>()
            + self.authorities.iter().map(|r| r.len()).sum::<usize>()
            + self.additionals.iter().map(|r| r.len()).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == DnsHeader::SIZE
    }
}

impl Default for DnsMessage {
    fn default() -> Self {
        Self::new()
    }
}
