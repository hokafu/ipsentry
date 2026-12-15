//! Wire format and crypto shared by the IPSentry beacon, registry and keeper.

pub mod crypto;
pub mod message;
pub mod types;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    /// A field is empty or could make the line-based signed message ambiguous.
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    #[error("invalid encoding")]
    Encoding,
    #[error("signature verification failed")]
    BadSignature,
    #[error("system random source failed")]
    Random,
}
