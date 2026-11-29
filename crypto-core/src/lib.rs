//! Čistá kryptografická logika: BBS (IETF / `signature_23`) nad BLS12-381.
//! Žádná závislost na FFI. Mostem do Kotlinu se stará crate `crypto-ffi`.

use std::collections::{BTreeMap, BTreeSet};

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use ark_std::rand::rngs::StdRng;
use ark_std::UniformRand;
use blake2::{Blake2b512, Digest};
use dock_crypto_utils::signature::MessageOrBlinding;

use bbs_plus::proof_23_ietf::{PoKOfSignature23G1Proof, PoKOfSignature23G1Protocol};
use bbs_plus::setup::{KeypairG2, PublicKeyG2, SecretKey as BbsSecretKey, SignatureParams23G1};
use bbs_plus::signature_23::Signature23G1;

pub use bbs_plus::error::BBSPlusError;

pub type Params = SignatureParams23G1<Bls12_381>;
pub type Keypair = KeypairG2<Bls12_381>;
pub type PublicKey = PublicKeyG2<Bls12_381>;
pub type SecretKey = BbsSecretKey<Fr>;
pub type Signature = Signature23G1<Bls12_381>;
pub type Proof = PoKOfSignature23G1Proof<Bls12_381>;

pub fn generate_messages(count: u32, rng: &mut StdRng) -> Vec<Fr> {
    (0..count).map(|_| Fr::rand(rng)).collect()
}

/// Převede textový atribut (např. "given_name: Jan") pomocí hashe na prvek tělesa Fr.
pub fn string_to_fr(msg: &str) -> Fr {
    Fr::from_le_bytes_mod_order(&Blake2b512::digest(msg.as_bytes()))
}

/// Issuer: parametry + klíče.
pub fn setup(rng: &mut StdRng, message_count: u32) -> (Params, Keypair) {
    let params = Params::generate_using_rng(rng, message_count);
    let keypair = Keypair::generate_using_rng_and_bbs23_params(rng, &params);
    (params, keypair)
}

/// Issuer: podpis všech zpráv.
pub fn sign(
    rng: &mut StdRng,
    messages: &[Fr],
    secret_key: &SecretKey,
    params: &Params,
) -> Result<Signature, BBSPlusError> {
    Signature::new(rng, messages, secret_key, params)
}

/// Fiat–Shamir: hash serializovaného stavu protokolu -> prvek pole Fr.
fn challenge_from_bytes(bytes: &[u8]) -> Fr {
    Fr::from_le_bytes_mod_order(&Blake2b512::digest(bytes))
}

/// Holder: důkaz znalosti podpisu s odhalením zpráv na indexech `revealed`.
/// Indexy mimo rozsah `messages` musí ohlídat volající (jinak by `messages[i]` panikoval).
pub fn prove(
    rng: &mut StdRng,
    signature: &Signature,
    params: &Params,
    messages: &[Fr],
    revealed: &BTreeSet<usize>,
) -> Result<Proof, BBSPlusError> {
    let msgs_and_blindings = messages.iter().enumerate().map(|(i, m)| {
        if revealed.contains(&i) {
            MessageOrBlinding::RevealMessage(m)
        } else {
            MessageOrBlinding::BlindMessageRandomly(m)
        }
    });

    let protocol =
        PoKOfSignature23G1Protocol::<Bls12_381>::init(rng, signature, params, msgs_and_blindings)?;

    let revealed_msgs: BTreeMap<usize, Fr> = revealed.iter().map(|&i| (i, messages[i])).collect();

    let mut bytes = Vec::new();
    protocol.challenge_contribution(&revealed_msgs, params, &mut bytes)?;
    let challenge = challenge_from_bytes(&bytes);

    protocol.gen_proof(&challenge)
}

/// Verifier: challenge si spočítá sám ze sdíleného stavu, nic se neposílá navíc.
/// Potřebuje jen veřejný klíč.
pub fn verify(
    proof: &Proof,
    revealed_msgs: &BTreeMap<usize, Fr>,
    public_key: &PublicKey,
    params: &Params,
) -> Result<(), BBSPlusError> {
    let mut bytes = Vec::new();
    proof.challenge_contribution(revealed_msgs, params, &mut bytes)?;
    let challenge = challenge_from_bytes(&bytes);

    proof.verify(
        revealed_msgs,
        &challenge,
        public_key.clone(), // impl Into<Prepared...> chce owned hodnotu
        params.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::SeedableRng;

    fn fixture() -> (StdRng, Params, Keypair, Vec<Fr>, Signature) {
        let mut rng = StdRng::seed_from_u64(42);
        let (params, keypair) = setup(&mut rng, 5);
        let messages = generate_messages(5, &mut rng);
        let signature = sign(&mut rng, &messages, &keypair.secret_key, &params).unwrap();
        signature
            .verify(&messages, keypair.public_key.clone(), params.clone())
            .unwrap();
        (rng, params, keypair, messages, signature)
    }

    #[test]
    fn test_bbs_core_flow() {
        let (mut rng, params, keypair, messages, signature) = fixture();
        let revealed: BTreeSet<usize> = [0, 2].into_iter().collect();

        let proof = prove(&mut rng, &signature, &params, &messages, &revealed).unwrap();

        let revealed_msgs: BTreeMap<usize, Fr> =
            revealed.iter().map(|&i| (i, messages[i])).collect();
        verify(&proof, &revealed_msgs, &keypair.public_key, &params)
            .expect("důkaz měl být validní");
    }

    #[test]
    fn tampered_revealed_message_is_rejected() {
        let (mut rng, params, keypair, messages, signature) = fixture();
        let revealed: BTreeSet<usize> = [0, 2].into_iter().collect();
        let proof = prove(&mut rng, &signature, &params, &messages, &revealed).unwrap();

        // Verifier dostane podvrženou hodnotu zprávy 2
        let mut bad: BTreeMap<usize, Fr> = revealed.iter().map(|&i| (i, messages[i])).collect();
        bad.insert(2, Fr::rand(&mut rng));
        assert!(verify(&proof, &bad, &keypair.public_key, &params).is_err());
    }
}
