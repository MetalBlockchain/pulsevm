//! ACP-118 signature requests: the peer-to-peer protocol a validator answers
//! when another node asks it to sign a warp message.
//!
//! A request arrives as an `AppRequest` whose body is
//! `uvarint(handler_id) || protobuf(SignatureRequest)`, where `handler_id` is
//! MetalGo's `p2p.SignatureRequestHandlerID` (2). The response is
//! `protobuf(SignatureResponse)` carrying this validator's BLS signature over
//! the unsigned message bytes.
//!
//! Answering these is what lets a subnet's validators (including PulseVM
//! validators) contribute to an aggregate signature. Without it, a node that
//! asks PulseVM validators to sign gets an error and the quorum can never be
//! reached.

use pulsevm_grpc::sdk::{
    SignatureRequest,
    SignatureResponse,
};

use super::{
    message::UnsignedMessage,
    signer::WarpSigner,
};

/// MetalGo's `p2p.SignatureRequestHandlerID`, the ACP-118 protocol identifier.
pub const SIGNATURE_REQUEST_HANDLER_ID: u64 = 2;

/// Upper bound on a signature request body. A request carries one unsigned
/// message; anything larger is rejected before decoding so a peer cannot force
/// an unbounded allocation.
pub const MAX_SIGNATURE_REQUEST_LEN: usize = 64 * 1024;

/// Failure to decode or answer an ACP-118 signature request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acp118Error {
    /// The request body was not a valid `SignatureRequest`.
    MalformedRequest(String),
    /// The message could not be parsed.
    MalformedMessage(String),
    /// The message was not addressed to this chain on this network.
    WrongMessageContext {
        network_id: u32,
        source_chain_id: [u8; 32],
    },
    /// Signing failed.
    SignFailed(String),
}

impl core::fmt::Display for Acp118Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Acp118Error::MalformedRequest(m) => write!(f, "malformed signature request: {m}"),
            Acp118Error::MalformedMessage(m) => write!(f, "malformed warp message: {m}"),
            Acp118Error::WrongMessageContext {
                network_id,
                source_chain_id,
            } => write!(
                f,
                "message is for network {network_id} chain {} and is not this chain's to sign",
                hex::encode(source_chain_id)
            ),
            Acp118Error::SignFailed(m) => write!(f, "failed to sign warp message: {m}"),
        }
    }
}

impl std::error::Error for Acp118Error {}

/// Decode the handler id prefix of an `AppRequest` body.
///
/// Returns the handler id and the remaining bytes, or `None` if the prefix is
/// not a valid uvarint.
pub fn parse_handler_id(request: &[u8]) -> Option<(u64, &[u8])> {
    let mut value: u64 = 0;
    let mut shift = 0;
    for (i, &byte) in request.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((value, &request[i + 1..]));
        }
        shift += 7;
    }
    None
}

/// Answer an ACP-118 signature request, returning the serialized
/// `SignatureResponse`.
///
/// The caller must have already checked that the request is addressed to
/// [`SIGNATURE_REQUEST_HANDLER_ID`].
///
/// Only messages this chain is entitled to sign are answered: the message must
/// be for this Avalanche network and name this chain as its source. Without that
/// check any peer could use the node as a signing oracle for arbitrary
/// messages.
pub fn answer_signature_request(
    signer: &dyn WarpSigner,
    network_id: u32,
    source_chain_id: [u8; 32],
    request_body: &[u8],
) -> Result<Vec<u8>, Acp118Error> {
    if request_body.len() > MAX_SIGNATURE_REQUEST_LEN {
        return Err(Acp118Error::MalformedRequest(format!(
            "request is {} bytes, limit is {MAX_SIGNATURE_REQUEST_LEN}",
            request_body.len()
        )));
    }

    let request: SignatureRequest = prost::Message::decode(request_body)
        .map_err(|e| Acp118Error::MalformedRequest(e.to_string()))?;

    let unsigned = UnsignedMessage::from_bytes(&request.message)
        .map_err(|e| Acp118Error::MalformedMessage(e.to_string()))?;

    if unsigned.network_id != network_id || unsigned.source_chain_id != source_chain_id {
        return Err(Acp118Error::WrongMessageContext {
            network_id: unsigned.network_id,
            source_chain_id: unsigned.source_chain_id,
        });
    }

    let signature = signer
        .sign(&unsigned)
        .map_err(|e| Acp118Error::SignFailed(e.to_string()))?;

    let response = SignatureResponse {
        signature: signature.to_bytes().to_vec(),
    };
    Ok(prost::Message::encode_to_vec(&response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::warp::signer::LocalBlsSigner;

    fn encode_request(message: &UnsignedMessage) -> Vec<u8> {
        let request = SignatureRequest {
            message: message.to_bytes(),
            justification: Vec::new(),
        };
        prost::Message::encode_to_vec(&request)
    }

    #[test]
    fn parses_handler_id_prefix() {
        let mut body = vec![SIGNATURE_REQUEST_HANDLER_ID as u8];
        body.extend_from_slice(b"payload");
        let (id, rest) = parse_handler_id(&body).unwrap();
        assert_eq!(id, SIGNATURE_REQUEST_HANDLER_ID);
        assert_eq!(rest, b"payload");
    }

    #[test]
    fn rejects_truncated_varint() {
        assert!(parse_handler_id(&[0x80]).is_none());
    }

    #[test]
    fn answers_with_verifiable_signature() {
        let signer = LocalBlsSigner::from_ikm(&[9u8; 32]).unwrap();
        let message = UnsignedMessage::new(1, [2u8; 32], b"payload".to_vec());
        let body = encode_request(&message);

        let response_bytes = answer_signature_request(&signer, 1, [2u8; 32], &body).unwrap();
        let response: SignatureResponse =
            prost::Message::decode(response_bytes.as_slice()).unwrap();

        let signature = pulsevm_crypto::bls::Signature::from_bytes(&response.signature).unwrap();
        assert!(pulsevm_crypto::bls::verify(
            &signer.public_key(),
            &signature,
            &message.to_bytes()
        ));
    }

    #[test]
    fn rejects_malformed_request() {
        let signer = LocalBlsSigner::from_ikm(&[9u8; 32]).unwrap();
        assert!(matches!(
            answer_signature_request(&signer, 1, [2u8; 32], &[0xff, 0xff, 0xff]),
            Err(Acp118Error::MalformedRequest(_))
        ));
    }

    #[test]
    fn rejects_oversized_request() {
        let signer = LocalBlsSigner::from_ikm(&[9u8; 32]).unwrap();
        let body = vec![0u8; MAX_SIGNATURE_REQUEST_LEN + 1];
        assert!(matches!(
            answer_signature_request(&signer, 1, [2u8; 32], &body),
            Err(Acp118Error::MalformedRequest(_))
        ));
    }

    /// A peer must not be able to use this node as a signing oracle for a
    /// message that belongs to another chain or network.
    #[test]
    fn rejects_message_for_another_chain() {
        let signer = LocalBlsSigner::from_ikm(&[9u8; 32]).unwrap();

        // Wrong source chain.
        let other_chain = UnsignedMessage::new(1, [3u8; 32], b"payload".to_vec());
        assert!(matches!(
            answer_signature_request(&signer, 1, [2u8; 32], &encode_request(&other_chain)),
            Err(Acp118Error::WrongMessageContext { .. })
        ));

        // Wrong network.
        let other_network = UnsignedMessage::new(2, [2u8; 32], b"payload".to_vec());
        assert!(matches!(
            answer_signature_request(&signer, 1, [2u8; 32], &encode_request(&other_network)),
            Err(Acp118Error::WrongMessageContext { .. })
        ));
    }
}
