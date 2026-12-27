//! The server's side of the key exchange that encrypts a native connection of a client.
//!
//! The server speaks first. A client that is about to send something worth protecting, such as
//! the token of a signed-in user, waits for the offer and answers with a sealed key. Every other
//! client skips the offer and goes on in the clear.
//!
//! Version 0 is the original scheme: one key for both directions. Version 1 splits it into one
//! key per direction and binds what both sides saw of the exchange into both. The offer carries
//! version 1 in fields that clients from before it ignore, so one offer serves both.
//!
//! A WebSocket connection goes without, there TLS does this.
//!
//! `libs/hbb_common` does not know version 1 yet. Its fields are therefore read and written as
//! unknown fields here.

use hbb_common::{
    anyhow::anyhow,
    bail,
    bytes::Bytes,
    protobuf::{Message as _, UnknownValueRef},
    rendezvous_proto::{rendezvous_message, KeyExchange, RendezvousMessage},
    tcp::Encrypt,
    ResultType,
};
use sodiumoxide::crypto::{box_, generichash, secretbox, sign};

const VERSION: u32 = 1;
// Prefix of what is signed as the parameters of the exchange: the key signs other messages too.
const PARAMS_DOMAIN: &[u8] = b"rdkx-params";
const SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const SPLIT_INITIATOR: u8 = 1;
const SPLIT_RESPONDER: u8 = 2;
// Fields of KeyExchange.
const FIELD_VERSION: u32 = 2;
const FIELD_SIGNED_PARAMS: u32 = 3;

/// An offer that waits for the first message of the client.
pub(crate) struct Offer {
    pk: [u8; box_::PUBLICKEYBYTES],
    sk: box_::SecretKey,
}

/// The two directions of an encrypted connection.
pub(crate) struct Keys {
    pub(crate) send: Encrypt,
    pub(crate) receive: Encrypt,
}

impl Offer {
    /// A new offer and the message that carries it.
    pub(crate) fn new(server_sk: &sign::SecretKey) -> (Self, RendezvousMessage) {
        let (pk, sk) = box_::gen_keypair();
        let mut pk = pk.0;
        // X25519 ignores this bit. Set, it tells the client that signed parameters must follow.
        pk[box_::PUBLICKEYBYTES - 1] |= 0x80;
        let mut exchange = KeyExchange {
            keys: vec![sign::sign(&pk, server_sk).into()],
            ..Default::default()
        };
        let fields = exchange.special_fields.mut_unknown_fields();
        fields.add_varint(FIELD_VERSION, VERSION as _);
        fields.add_length_delimited(FIELD_SIGNED_PARAMS, sign::sign(&params(&pk), server_sk));
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_key_exchange(exchange);
        (Self { pk, sk }, msg_out)
    }

    /// The keys, if the first message of the client takes the offer. `None` if it does not.
    pub(crate) fn accept(self, first_message: &[u8]) -> ResultType<Option<Keys>> {
        let Ok(RendezvousMessage {
            union: Some(rendezvous_message::Union::KeyExchange(exchange)),
            ..
        }) = RendezvousMessage::parse_from_bytes(first_message)
        else {
            return Ok(None);
        };
        let [their_pk, sealed_key] = &exchange.keys[..] else {
            bail!("invalid key exchange message");
        };
        let key = Encrypt::decode(sealed_key, their_pk, &self.sk)?;
        let version = match exchange.special_fields.unknown_fields().get(FIELD_VERSION) {
            Some(UnknownValueRef::Varint(version)) => version,
            _ => 0,
        };
        let (send, receive) = match version {
            0 => (key.clone(), key),
            1 => (
                split_key(&key, SPLIT_RESPONDER, their_pk, &self.pk)?,
                split_key(&key, SPLIT_INITIATOR, their_pk, &self.pk)?,
            ),
            _ => bail!("key exchange version {version} was not offered"),
        };
        Ok(Some(Keys {
            send: Encrypt::new(send),
            receive: Encrypt::new(receive),
        }))
    }
}

/// What the server signs beside its key: the key as it went out and the newest version it speaks.
fn params(pk: &[u8]) -> Vec<u8> {
    let mut params = PARAMS_DOMAIN.to_vec();
    params.extend([1 << 3 | 2, pk.len() as u8]);
    params.extend(pk);
    params.extend([2 << 3, VERSION as u8]);
    params
}

/// The key of one direction in version 1. The client is the initiator, it sends the sealed key.
fn split_key(
    key: &secretbox::Key,
    direction: u8,
    initiator_pk: &Bytes,
    responder_pk: &[u8],
) -> ResultType<secretbox::Key> {
    let failed = |_| anyhow!("key derivation failed");
    let mut hash =
        generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
    for part in [
        SPLIT_CONTEXT,
        &[direction],
        &VERSION.to_le_bytes(), // offered
        &VERSION.to_le_bytes(), // picked
        initiator_pk,
        responder_pk,
    ] {
        hash.update(part).map_err(failed)?;
    }
    secretbox::Key::from_slice(hash.finalize().map_err(failed)?.as_ref())
        .ok_or_else(|| anyhow!("key derivation failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::bytes::BytesMut;

    /// The client's answer to an offer, and its keys. `version` is what it picks.
    fn answer(offer: &RendezvousMessage, version: u32) -> (Vec<u8>, Encrypt, Encrypt) {
        let server_pk = signing_key().0;
        let offered = sign::verify(&offer.key_exchange().keys[0], &server_pk).unwrap();
        let (pk, sk) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let sealed = box_::seal(
            &key.0,
            &box_::Nonce([0u8; box_::NONCEBYTES]),
            &box_::PublicKey::from_slice(&offered).unwrap(),
            &sk,
        );
        let pk: Bytes = pk.0.to_vec().into();
        let mut exchange = KeyExchange {
            keys: vec![pk.clone(), sealed.into()],
            ..Default::default()
        };
        if version > 0 {
            exchange
                .special_fields
                .mut_unknown_fields()
                .add_varint(FIELD_VERSION, version as _);
        }
        let mut message = RendezvousMessage::new();
        message.set_key_exchange(exchange);
        let (send, receive) = if version == 0 {
            (key.clone(), key)
        } else {
            (
                split_key(&key, SPLIT_INITIATOR, &pk, &offered).unwrap(),
                split_key(&key, SPLIT_RESPONDER, &pk, &offered).unwrap(),
            )
        };
        (
            message.write_to_bytes().unwrap(),
            Encrypt::new(send),
            Encrypt::new(receive),
        )
    }

    fn signing_key() -> (sign::PublicKey, sign::SecretKey) {
        sign::keypair_from_seed(&sign::Seed([7u8; sign::SEEDBYTES]))
    }

    fn read(cipher: &mut Encrypt, data: &[u8]) -> Vec<u8> {
        let mut data = BytesMut::from(data);
        cipher.dec(&mut data).unwrap();
        data.to_vec()
    }

    #[test]
    fn both_versions_encrypt_both_directions() {
        for version in [0, 1] {
            let (offer, message) = Offer::new(&signing_key().1);
            let (message, mut send, mut receive) = answer(&message, version);
            let mut keys = offer.accept(&message).unwrap().unwrap();
            for text in [b"first", b"again"] {
                assert_eq!(read(&mut keys.receive, &send.enc(text)), text);
                assert_eq!(read(&mut receive, &keys.send.enc(text)), text);
            }
        }
    }

    #[test]
    fn version_1_uses_another_key_per_direction() {
        let (offer, message) = Offer::new(&signing_key().1);
        let (message, mut send, _) = answer(&message, 1);
        let mut keys = offer.accept(&message).unwrap().unwrap();
        assert_ne!(send.enc(b"same text"), keys.send.enc(b"same text"));
    }

    #[test]
    fn the_offer_is_signed_with_its_parameters() {
        let (pk, sk) = signing_key();
        let (_, message) = Offer::new(&sk);
        let exchange = message.key_exchange();
        let key = sign::verify(&exchange.keys[0], &pk).unwrap();
        assert_eq!(key.len(), box_::PUBLICKEYBYTES);
        assert_ne!(key[box_::PUBLICKEYBYTES - 1] & 0x80, 0);
        let fields = exchange.special_fields.unknown_fields();
        assert!(matches!(
            fields.get(FIELD_VERSION),
            Some(UnknownValueRef::Varint(1))
        ));
        let Some(UnknownValueRef::LengthDelimited(signed)) = fields.get(FIELD_SIGNED_PARAMS) else {
            panic!("no signed parameters");
        };
        let signed = sign::verify(signed, &pk).unwrap();
        let params = signed.strip_prefix(PARAMS_DOMAIN).unwrap();
        // KxParams { bytes pk = 1; uint32 version = 2; }
        assert_eq!(params[..2], [0x0a, 32]);
        assert_eq!(params[2..34], key[..]);
        assert_eq!(params[34..], [0x10, 1]);
    }

    #[test]
    fn a_client_that_ignores_the_offer_stays_in_the_clear() {
        let (offer, _) = Offer::new(&signing_key().1);
        let mut request = RendezvousMessage::new();
        request.set_test_nat_request(Default::default());
        let request = request.write_to_bytes().unwrap();
        assert!(offer.accept(&request).unwrap().is_none());
    }

    #[test]
    fn a_broken_answer_is_refused() {
        let (offer, message) = Offer::new(&signing_key().1);
        assert!(offer.accept(&answer(&message, 2).0).is_err());

        // Sealed to the offer of another connection.
        let (offer, _) = Offer::new(&signing_key().1);
        let (_, other) = Offer::new(&signing_key().1);
        assert!(offer.accept(&answer(&other, 1).0).is_err());

        let (offer, message) = Offer::new(&signing_key().1);
        assert!(offer.accept(&message.write_to_bytes().unwrap()).is_err());
    }
}
