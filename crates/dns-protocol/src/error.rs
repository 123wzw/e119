use thiserror::Error;

#[derive(Error, Debug)]
pub enum DnsError {
    #[error("Invalid DNS message: {0}")]
    InvalidMessage(String),
    
    #[error("Invalid domain name: {0}")]
    InvalidName(String),
    
    #[error("Message too short")]
    MessageTooShort,
    
    #[error("Label too long")]
    LabelTooLong,
    
    #[error("Name too long")]
    NameTooLong,
    
    #[error("Invalid record type: {0}")]
    InvalidRecordType(u16),
    
    #[error("Invalid record class: {0}")]
    InvalidRecordClass(u16),
    
    #[error("Invalid opcode: {0}")]
    InvalidOpcode(u8),
    
    #[error("Invalid response code: {0}")]
    InvalidResponseCode(u8),
    
    #[error("Compression pointer loop detected")]
    CompressionLoop,
    
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

pub type Result<T> = std::result::Result<T, DnsError>;
