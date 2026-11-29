//! Krok 1: „Znám x takové, že Poseidon(x) = h“, kde h je veřejný vstup.
//! Jednoduchý obvod pro ověření celé cesty (SRS, compile, prove, verify, FFI)
//! a zároveň kontrola, že Poseidon gadget v obvodu sedí s nativním hashem.

use dusk_plonk::prelude::{Circuit, Compiler, Composer, Error};
use dusk_poseidon::{Domain, Hash, HashGadget};
use rand_core::{CryptoRng, RngCore};

use crate::{BlsScalar, Proof, Prover, PublicParameters, Verifier};

const LABEL: &[u8] = b"eudi-crypto-tester/preimage/v1";

#[derive(Debug, Default)]
pub struct PreimageCircuit {
    /// Soukromý svědek.
    preimage: BlsScalar,
    /// Veřejný vstup (Poseidon hash předobrazu).
    digest: BlsScalar,
}

impl Circuit for PreimageCircuit {
    fn circuit(&self, composer: &mut Composer) -> Result<(), Error> {
        let x = composer.append_witness(self.preimage);
        let h = HashGadget::digest(composer, Domain::Other, &[x]);
        let public = composer.append_public(self.digest);
        composer.assert_equal(h[0], public);
        Ok(())
    }
}

/// Nativní Poseidon hash (stejná funkce, jakou obvod dokazuje).
pub fn native_digest(preimage: &BlsScalar) -> BlsScalar {
    Hash::digest(Domain::Other, &[*preimage])[0]
}

pub fn compile(pp: &PublicParameters) -> Result<(Prover, Verifier), Error> {
    Compiler::compile::<PreimageCircuit>(pp, LABEL)
}

/// Vrací důkaz a veřejné vstupy (tak, jak je počítá prover).
pub fn prove<R: RngCore + CryptoRng>(
    prover: &Prover,
    rng: &mut R,
    preimage: BlsScalar,
) -> Result<(Proof, Vec<BlsScalar>), Error> {
    let circuit = PreimageCircuit {
        preimage,
        digest: native_digest(&preimage),
    };
    prover.prove(rng, &circuit)
}

pub fn verify(
    verifier: &Verifier,
    proof: &Proof,
    public_inputs: &[BlsScalar],
) -> Result<(), Error> {
    verifier.verify(proof, public_inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{proof_from_bytes, proof_to_bytes, scalars_from_bytes, scalars_to_bytes, setup_srs, string_to_scalar};
    use rand_core::OsRng;

    fn compiled() -> (Prover, Verifier) {
        let pp = setup_srs(&mut OsRng, 12).expect("SRS");
        compile(&pp).expect("compile")
    }

    #[test]
    fn valid_proof_verifies_and_roundtrips_through_bytes() {
        let (prover, verifier) = compiled();
        let x = string_to_scalar("tajne heslo");

        let (proof, pi) = prove(&prover, &mut OsRng, x).expect("prove");
        // veřejný vstup z provera je přesně nativní hash
        assert_eq!(pi, vec![native_digest(&x)]);
        verify(&verifier, &proof, &pi).expect("verify");

        // totéž přes bajty, tedy to, co poteče přes FFI
        let proof2 = proof_from_bytes(&proof_to_bytes(&proof)).expect("proof bytes");
        let pi2 = scalars_from_bytes(&scalars_to_bytes(&pi)).expect("pi bytes");
        verify(&verifier, &proof2, &pi2).expect("verify po serializaci");
    }

    #[test]
    fn wrong_public_input_is_rejected() {
        let (prover, verifier) = compiled();
        let (proof, _) = prove(&prover, &mut OsRng, string_to_scalar("a")).unwrap();
        let wrong = vec![native_digest(&string_to_scalar("b"))];
        assert!(verify(&verifier, &proof, &wrong).is_err());
    }

    #[test]
    fn tampered_proof_bytes_are_rejected() {
        let (prover, verifier) = compiled();
        let (proof, pi) = prove(&prover, &mut OsRng, string_to_scalar("a")).unwrap();
        let mut bytes = proof_to_bytes(&proof);
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        // buď se nepodaří dekódovat, nebo neprojde ověřením
        let rejected = match proof_from_bytes(&bytes) {
            Err(_) => true,
            Ok(p) => verify(&verifier, &p, &pi).is_err(),
        };
        assert!(rejected);
    }
}
