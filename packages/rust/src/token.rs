use crate::error::CalckError;

/// Compact CALCK1 token: `CALCK1.<session_id>.<epoch>.<seq>.<sig>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalckToken {
    pub session_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub sig: String,
}

impl CalckToken {
    /// Formats as `CALCK1.<session_id>.<epoch>.<seq>.<sig>`.
    pub fn to_compact_string(&self) -> String {
        format!("CALCK1.{}.{}.{}.{}", self.session_id, self.epoch, self.seq, self.sig)
    }

    /// Parses a compact token (with or without leading `CALCK1 ` / `Authorization:` prefix).
    pub fn parse(raw: &str) -> Result<Self, CalckError> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 5 || parts[0] != "CALCK1" {
            return Err(CalckError::InvalidTokenFormat(
                "expected CALCK1.<session_id>.<epoch>.<seq>.<sig>".into(),
            ));
        }
        let session_id = parts[1];
        if session_id.is_empty() {
            return Err(CalckError::InvalidTokenFormat("empty session_id".into()));
        }
        let epoch = parts[2]
            .parse::<u64>()
            .map_err(|_| CalckError::InvalidTokenFormat("invalid epoch".into()))?;
        let seq = parts[3]
            .parse::<u64>()
            .map_err(|_| CalckError::InvalidTokenFormat("invalid seq".into()))?;
        let sig = parts[4];
        if sig.is_empty() {
            return Err(CalckError::InvalidTokenFormat("empty sig".into()));
        }

        Ok(Self {
            session_id: session_id.to_string(),
            epoch,
            seq,
            sig: sig.to_string(),
        })
    }
}
