use crate::error::{DnsError, Result};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName {
    labels: Vec<String>,
}

impl DomainName {
    pub fn new(labels: Vec<String>) -> Self {
        Self { labels }
    }

    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    pub fn from_str(name: &str) -> Result<Self> {
        if name.is_empty() || name == "." {
            return Ok(Self::root());
        }

        let labels: Vec<String> = name
            .trim_end_matches('.')
            .split('.')
            .map(|s| s.to_string())
            .collect();

        for label in &labels {
            if label.len() > 63 {
                return Err(DnsError::LabelTooLong);
            }
        }

        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
            return Err(DnsError::NameTooLong);
        }

        Ok(Self { labels })
    }

    pub fn parse(data: &[u8], offset: usize) -> Result<(Self, usize)> {
        let mut labels = Vec::new();
        let mut pos = offset;
        let mut jumped = false;
        let mut final_pos = offset;
        let mut jumps = 0;
        const MAX_JUMPS: usize = 10;

        loop {
            if pos >= data.len() {
                return Err(DnsError::MessageTooShort);
            }

            let length = data[pos];
            pos += 1;

            if length == 0 {
                if !jumped {
                    final_pos = pos;
                }
                break;
            }

            if (length & 0xC0) == 0xC0 {
                if pos >= data.len() {
                    return Err(DnsError::MessageTooShort);
                }

                jumps += 1;
                if jumps > MAX_JUMPS {
                    return Err(DnsError::CompressionLoop);
                }

                let pointer = ((length & 0x3F) as usize) << 8 | data[pos] as usize;
                pos = pointer;
                jumped = true;
                final_pos = pos + 1;
                continue;
            }

            if pos + length as usize > data.len() {
                return Err(DnsError::MessageTooShort);
            }

            let label = String::from_utf8(data[pos..pos + length as usize].to_vec())?;
            labels.push(label);
            pos += length as usize;

            if !jumped {
                final_pos = pos;
            }
        }

        Ok((Self { labels }, final_pos))
    }

    pub fn write(&self, data: &mut [u8], offset: usize) -> Result<usize> {
        let mut pos = offset;

        for label in &self.labels {
            let len = label.len();
            if len > 63 {
                return Err(DnsError::LabelTooLong);
            }

            if pos + 1 + len > data.len() {
                return Err(DnsError::MessageTooShort);
            }

            data[pos] = len as u8;
            pos += 1;
            data[pos..pos + len].copy_from_slice(label.as_bytes());
            pos += len;
        }

        if pos + 1 > data.len() {
            return Err(DnsError::MessageTooShort);
        }
        data[pos] = 0;
        pos += 1;

        Ok(pos)
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    pub fn len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            write!(f, ".")
        } else {
            write!(f, "{}.", self.labels.join("."))
        }
    }
}

impl From<Vec<String>> for DomainName {
    fn from(labels: Vec<String>) -> Self {
        Self { labels }
    }
}
