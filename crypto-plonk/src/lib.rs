//! zk-SNARK PLONK (KZG nad BLS12-381) postavený na `dusk-plonk` a Poseidon hashi
//! z `dusk-poseidon`. Žádná závislost na FFI, mostem do Kotlinu je `crypto-ffi`.

use blake2::{Blake2b512, Digest};
use dusk_bytes::{DeserializableSlice, Serializable};
use rand_core::{CryptoRng, RngCore};

pub use rand_core::OsRng;

pub use dusk_plonk::prelude::{
    BlsScalar, Error as PlonkError, Proof, Prover, PublicParameters, Verifier,
};

pub mod credential;
pub mod disclosure;
pub mod preimage;

/// Meze pro velikost SRS (2^n). Dolní mez brání zbytečně malému SRS, horní mez
/// chrání před přetečením posunu a před alokací mnoha GB paměti na telefonu.
pub const MIN_LOG2_DEGREE: u32 = 8;
pub const MAX_LOG2_DEGREE: u32 = 20;

/// Délka jednoho serializovaného prvku pole (veřejný vstup).
pub const SCALAR_SIZE: usize = 32;

/// Vygeneruje SRS pro KZG. **Pouze pro testování a měření**: kdo SRS generuje,
/// zná „toxický odpad“, takže pro ostrý provoz je potřeba důvěryhodný ceremoniál.
pub fn setup_srs<R: RngCore + CryptoRng>(
    rng: &mut R,
    log2_degree: u32,
) -> Result<PublicParameters, PlonkError> {
    PublicParameters::setup(1usize << log2_degree, rng)
}

/// Textový atribut -> prvek pole. Stejný hash (Blake2b-512, little-endian
/// redukce) jako `string_to_fr` v `crypto-core`, takže stejný řetězec dá u BBS
/// i u PLONK stejný prvek tělesa Fr (obě používají skalární pole BLS12-381).
pub fn string_to_scalar(msg: &str) -> BlsScalar {
    let digest = Blake2b512::digest(msg.as_bytes());
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    BlsScalar::from_bytes_wide(&wide)
}

/// Rovnoměrný náhodný prvek pole (512 bitů náhody zredukovaných modulo r).
pub fn random_scalar<R: RngCore>(rng: &mut R) -> BlsScalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    BlsScalar::from_bytes_wide(&wide)
}

// --- Serializace (přes FFI jdou jen bajty) ---

pub fn proof_to_bytes(proof: &Proof) -> Vec<u8> {
    proof.to_bytes().to_vec()
}

pub fn proof_from_bytes(bytes: &[u8]) -> Result<Proof, dusk_bytes::Error> {
    Proof::from_slice_exact(bytes)
}

/// Veřejné vstupy se serializují jako zřetězené 32bajtové prvky.
pub fn scalars_to_bytes(scalars: &[BlsScalar]) -> Vec<u8> {
    scalars.iter().flat_map(|s| s.to_bytes()).collect()
}

pub fn scalars_from_bytes(bytes: &[u8]) -> Result<Vec<BlsScalar>, dusk_bytes::Error> {
    if bytes.len() % SCALAR_SIZE != 0 {
        return Err(dusk_bytes::Error::InvalidData);
    }
    bytes
        .chunks_exact(SCALAR_SIZE)
        .map(BlsScalar::from_slice)
        .collect()
}

/// Přesně jeden 32bajtový prvek pole.
pub fn scalar_from_bytes(bytes: &[u8]) -> Result<BlsScalar, dusk_bytes::Error> {
    if bytes.len() != SCALAR_SIZE {
        return Err(dusk_bytes::Error::InvalidData);
    }
    BlsScalar::from_slice(bytes)
}
