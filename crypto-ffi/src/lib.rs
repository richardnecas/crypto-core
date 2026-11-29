//! FFI most (UniFFI) nad `crypto-core`.
//! Přes hranici jdou jen bajty, řetězce a jednoduché records. Žádná arkworks struktura.

mod plonk;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ark_bls12_381::Fr;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use crypto_core::{Params, Proof, PublicKey, SecretKey, Signature};

uniffi::setup_scaffolding!();

/// Chyby, které se bezpečně přeloží do Kotlin výjimek (`CryptoException`).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CryptoError {
    #[error("Chyba při serializaci/deserializaci dat: {0}")]
    SerializationError(String),
    #[error("Kryptografická chyba BBS+: {0}")]
    BbsError(String),
    #[error("Chyba PLONK: {0}")]
    PlonkError(String),
    #[error("Neplatný vstup: {0}")]
    InvalidInput(String),
}

// Serializace arkworks struktur na bajty a zpět
fn to_bytes<T: CanonicalSerialize>(item: &T) -> Result<Vec<u8>, CryptoError> {
    let mut buf = Vec::new();
    item.serialize_compressed(&mut buf)
        .map_err(|e| CryptoError::SerializationError(e.to_string()))?;
    Ok(buf)
}

fn from_bytes<T: CanonicalDeserialize>(bytes: &[u8]) -> Result<T, CryptoError> {
    T::deserialize_compressed(bytes).map_err(|e| CryptoError::SerializationError(e.to_string()))
}

// --- Datové struktury (Records) přenášené do Kotlinu ---

#[derive(uniffi::Record)]
pub struct BbsSetupResult {
    pub params_bytes: Vec<u8>,
    pub public_key_bytes: Vec<u8>,
    pub secret_key_bytes: Vec<u8>,
    pub execution_time_ms: u64,
}

#[derive(uniffi::Record)]
pub struct BbsSignResult {
    pub signature_bytes: Vec<u8>,
    pub signature_size_bytes: u64,
    pub execution_time_ms: u64,
}

#[derive(uniffi::Record)]
pub struct BbsProofResult {
    pub proof_bytes: Vec<u8>,
    pub proof_size_bytes: u64,
    pub execution_time_ms: u64,
}

#[derive(uniffi::Record)]
pub struct BbsVerifyResult {
    pub is_valid: bool,
    pub execution_time_ms: u64,
}

#[derive(uniffi::Record)]
pub struct RevealedAttribute {
    pub index: u32,
    pub value: String,
}

// --- Exportované funkce volatelné přímo z Kotlinu ---

#[uniffi::export]
pub fn ffi_bbs_setup(message_count: u32) -> Result<BbsSetupResult, CryptoError> {
    if message_count == 0 {
        return Err(CryptoError::InvalidInput(
            "Počet zpráv musí být větší než 0".into(),
        ));
    }
    let start = Instant::now();
    let mut rng = StdRng::from_entropy();
    let (params, keypair) = crypto_core::setup(&mut rng, message_count);
    let elapsed = start.elapsed().as_millis() as u64;

    Ok(BbsSetupResult {
        params_bytes: to_bytes(&params)?,
        public_key_bytes: to_bytes(&keypair.public_key)?,
        secret_key_bytes: to_bytes(&keypair.secret_key)?,
        execution_time_ms: elapsed,
    })
}

#[uniffi::export]
pub fn ffi_bbs_sign(
    messages: Vec<String>,
    secret_key_bytes: Vec<u8>,
    params_bytes: Vec<u8>,
) -> Result<BbsSignResult, CryptoError> {
    let params: Params = from_bytes(&params_bytes)?;
    let sk: SecretKey = from_bytes(&secret_key_bytes)?;
    let fr_messages: Vec<Fr> = messages
        .iter()
        .map(|m| crypto_core::string_to_fr(m))
        .collect();

    let start = Instant::now();
    let mut rng = StdRng::from_entropy();
    let signature = crypto_core::sign(&mut rng, &fr_messages, &sk, &params)
        .map_err(|e| CryptoError::BbsError(format!("{:?}", e)))?;
    let elapsed = start.elapsed().as_millis() as u64;

    let sig_bytes = to_bytes(&signature)?;
    let size = sig_bytes.len() as u64;

    Ok(BbsSignResult {
        signature_bytes: sig_bytes,
        signature_size_bytes: size,
        execution_time_ms: elapsed,
    })
}

#[uniffi::export]
pub fn ffi_bbs_prove(
    messages: Vec<String>,
    revealed_indices: Vec<u32>,
    signature_bytes: Vec<u8>,
    params_bytes: Vec<u8>,
) -> Result<BbsProofResult, CryptoError> {
    let params: Params = from_bytes(&params_bytes)?;
    let signature: Signature = from_bytes(&signature_bytes)?;
    let fr_messages: Vec<Fr> = messages
        .iter()
        .map(|m| crypto_core::string_to_fr(m))
        .collect();
    let revealed_set: BTreeSet<usize> = revealed_indices.into_iter().map(|i| i as usize).collect();
    if let Some(&bad) = revealed_set.iter().find(|&&i| i >= fr_messages.len()) {
        return Err(CryptoError::InvalidInput(format!(
            "Index {bad} je mimo rozsah (počet zpráv: {})",
            fr_messages.len()
        )));
    }

    let start = Instant::now();
    let mut rng = StdRng::from_entropy();
    let proof = crypto_core::prove(&mut rng, &signature, &params, &fr_messages, &revealed_set)
        .map_err(|e| CryptoError::BbsError(format!("{:?}", e)))?;
    let elapsed = start.elapsed().as_millis() as u64;

    let proof_bytes = to_bytes(&proof)?;
    let size = proof_bytes.len() as u64;

    Ok(BbsProofResult {
        proof_bytes,
        proof_size_bytes: size,
        execution_time_ms: elapsed,
    })
}

#[uniffi::export]
pub fn ffi_bbs_verify(
    proof_bytes: Vec<u8>,
    revealed_attributes: Vec<RevealedAttribute>,
    public_key_bytes: Vec<u8>,
    params_bytes: Vec<u8>,
) -> Result<BbsVerifyResult, CryptoError> {
    let params: Params = from_bytes(&params_bytes)?;
    let pk: PublicKey = from_bytes(&public_key_bytes)?;
    let proof: Proof = from_bytes(&proof_bytes)?;

    let mut revealed_msgs = BTreeMap::new();
    for attr in revealed_attributes {
        revealed_msgs.insert(attr.index as usize, crypto_core::string_to_fr(&attr.value));
    }

    let start = Instant::now();
    let res = crypto_core::verify(&proof, &revealed_msgs, &pk, &params);
    let elapsed = start.elapsed().as_millis() as u64;

    Ok(BbsVerifyResult {
        is_valid: res.is_ok(),
        execution_time_ms: elapsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Vec<String> {
        vec![
            "given_name: Jan".to_string(),
            "family_name: Novak".to_string(),
            "birth_date: 1999-05-12".to_string(),
            "nationality: CZ".to_string(),
            "age_over_18: true".to_string(),
        ]
    }

    #[test]
    fn test_ffi_end_to_end_flow() {
        // Simuluje přesně to, co bude z Kotlinu volat Android.
        let claims = claims();

        let setup_res = ffi_bbs_setup(claims.len() as u32).expect("Setup selhal");

        let sign_res = ffi_bbs_sign(
            claims.clone(),
            setup_res.secret_key_bytes,
            setup_res.params_bytes.clone(),
        )
            .expect("Podpis selhal");
        assert!(sign_res.signature_size_bytes > 0);

        // Holder odhalí jen index 0 a 4 (jméno a věk > 18)
        let proof_res = ffi_bbs_prove(
            claims.clone(),
            vec![0, 4],
            sign_res.signature_bytes,
            setup_res.params_bytes.clone(),
        )
            .expect("Tvorba důkazu selhala");

        println!(
            "Důkaz vygenerován za {} ms, velikost: {} B",
            proof_res.execution_time_ms, proof_res.proof_size_bytes
        );

        let revealed_attrs = vec![
            RevealedAttribute { index: 0, value: "given_name: Jan".to_string() },
            RevealedAttribute { index: 4, value: "age_over_18: true".to_string() },
        ];
        let verify_res = ffi_bbs_verify(
            proof_res.proof_bytes,
            revealed_attrs,
            setup_res.public_key_bytes,
            setup_res.params_bytes,
        )
            .expect("Verifikace selhala");

        assert!(verify_res.is_valid, "FFI ZKP důkaz musí být platný!");
    }

    #[test]
    fn ffi_rejects_forged_attribute() {
        let claims = claims();
        let setup_res = ffi_bbs_setup(claims.len() as u32).unwrap();
        let sign_res = ffi_bbs_sign(
            claims.clone(),
            setup_res.secret_key_bytes,
            setup_res.params_bytes.clone(),
        )
            .unwrap();
        let proof_res = ffi_bbs_prove(
            claims,
            vec![0, 4],
            sign_res.signature_bytes,
            setup_res.params_bytes.clone(),
        )
            .unwrap();

        // Verifier dostane jiné tvrzení, než které holder podepsal
        let forged = vec![
            RevealedAttribute { index: 0, value: "given_name: Jan".to_string() },
            RevealedAttribute { index: 4, value: "age_over_18: false".to_string() },
        ];
        let res = ffi_bbs_verify(
            proof_res.proof_bytes,
            forged,
            setup_res.public_key_bytes,
            setup_res.params_bytes,
        )
            .unwrap();
        assert!(!res.is_valid);
    }

    #[test]
    fn ffi_prove_rejects_out_of_range_index() {
        let claims = claims();
        let setup_res = ffi_bbs_setup(claims.len() as u32).unwrap();
        let sign_res = ffi_bbs_sign(
            claims.clone(),
            setup_res.secret_key_bytes,
            setup_res.params_bytes.clone(),
        )
            .unwrap();

        let res = ffi_bbs_prove(
            claims,
            vec![0, 99],
            sign_res.signature_bytes,
            setup_res.params_bytes,
        );
        assert!(matches!(res, Err(CryptoError::InvalidInput(_))));
    }
}
