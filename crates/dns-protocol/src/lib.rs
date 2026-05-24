pub mod error;
pub mod header;
pub mod message;
pub mod name;
pub mod question;
pub mod record;
pub mod rdata;

pub use error::{DnsError, Result};
pub use header::{DnsHeader, DnsFlags, Opcode, ResponseCode};
pub use message::DnsMessage;
pub use name::DomainName;
pub use question::DnsQuestion;
pub use record::{DnsRecord, RecordClass, RecordType};
pub use rdata::RData;
