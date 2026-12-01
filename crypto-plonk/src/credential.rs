//! Krok 3: selektivní odhalení atributů s podpisem vydavatele ověřeným UVNITŘ obvodu.
//!
//! Vydavatel podepíše závazek C = Poseidon(m_0..m_{N-1}, r) Schnorrovým podpisem
//! nad JubJub (`jubjub-schnorr`). Obvod dokazuje:
//!   1. znám atributy a blinding, ze kterých vznikne C,
//!   2. existuje platný podpis vydavatele (jeho veřejný klíč je veřejný vstup) na C,
//!   3. odhalené atributy sedí s veřejnými hodnotami.
//!
//! C ani podpis nejsou veřejné vstupy, takže důkaz neobsahuje nic, co by různé
//! předložení téhož pověření dovolovalo propojit. To je rozdíl proti kroku 2.
//! Žádné BBS: jde o samostatné schéma s vlastním podpisem.

use std::collections::{BTreeMap, BTreeSet};

use dusk_bytes::Serializable;
use dusk_plonk::prelude::{
    Circuit, Compiler, Composer, Constraint, Error, JubJubAffine, JubJubExtended, JubJubScalar,
    Witness,
};
use dusk_poseidon::{Domain, HashGadget};
use jubjub_schnorr::gadgets::verify_signature;
use rand_core::{CryptoRng, RngCore};

use crate::{random_scalar, BlsScalar, Proof, Prover, PublicParameters, Verifier};

pub use jubjub_schnorr::{
    PublicKey as IssuerPublicKey, SecretKey as IssuerSecretKey, Signature as IssuerSignature,
};

/// Počet atributů, se kterým pracuje FFI (stejných pět jako u BBS testu).
pub const ATTRIBUTES: usize = 5;

const LABEL: &[u8] = b"eudi-crypto-tester/credential/v1";

#[derive(Debug)]
pub struct CredentialCircuit<const N: usize> {
    attributes: [BlsScalar; N],
    blinding: BlsScalar,
    signature_u: JubJubScalar,
    signature_r: JubJubExtended,
    issuer_pk: JubJubExtended,
    revealed: [bool; N],
}

fn generator() -> JubJubExtended {
    *IssuerPublicKey::from(&IssuerSecretKey::from(JubJubScalar::from(1u64))).as_ref()
}

impl<const N: usize> Default for CredentialCircuit<N> {
    /// Hodnoty slouží jen k odvození tvaru obvodu při kompilaci. Body jsou
    /// generátor, aby se gadgety nikdy nesetkaly s degenerovaným bodem.
    fn default() -> Self {
        Self {
            attributes: [BlsScalar::zero(); N],
            blinding: BlsScalar::zero(),
            signature_u: JubJubScalar::from(0u64),
            signature_r: generator(),
            issuer_pk: generator(),
            revealed: [false; N],
        }
    }
}

impl<const N: usize> Circuit for CredentialCircuit<N> {
    fn circuit(&self, composer: &mut Composer) -> Result<(), Error> {
        // Soukromí svědci: atributy a blinding
        let mut inputs: Vec<Witness> = Vec::with_capacity(N + 1);
        for a in &self.attributes {
            inputs.push(composer.append_witness(*a));
        }
        inputs.push(composer.append_witness(self.blinding));

        // Veřejný klíč vydavatele (x, y). Příslušnost do podskupiny prvočíselného
        // řádu vynucuje obvod sám, nespoléhá se na to, že ji zkontroloval verifier.
        let pk_point = composer.append_public_point(self.issuer_pk)?;
        let issuer_pk = composer.assert_torsion_free_point(pk_point);

        // Odhalení atributů: pro každé i veřejná dvojice (s_i, d_i), s_i * (m_i - d_i) = 0
        for i in 0..N {
            let (flag, value) = if self.revealed[i] {
                (BlsScalar::one(), self.attributes[i])
            } else {
                (BlsScalar::zero(), BlsScalar::zero())
            };
            let selector = composer.append_public(flag);
            let disclosed = composer.append_public(value);

            composer.component_boolean(selector);
            let diff = composer.gate_add(
                Constraint::new()
                    .left(1)
                    .right(-BlsScalar::one())
                    .a(inputs[i])
                    .b(disclosed),
            );
            let prod = composer.gate_mul(Constraint::new().mult(1).a(selector).b(diff));
            composer.assert_equal_constant(prod, BlsScalar::zero(), None);
        }

        // Závazek zůstává soukromý (svědek), nikdy se nestane veřejným vstupem
        let commitment = HashGadget::digest(composer, Domain::Other, &inputs)[0];

        // Podpis vydavatele na závazku, také jen jako soukromý svědek
        let u = composer.append_witness(self.signature_u);
        let r = composer.append_point(self.signature_r)?;
        verify_signature(composer, u, r, issuer_pk, commitment)?;
        Ok(())
    }
}

// --- Vydavatel ---

pub fn issuer_keygen<R: RngCore + CryptoRng>(rng: &mut R) -> (IssuerSecretKey, IssuerPublicKey) {
    let sk = IssuerSecretKey::random(rng);
    let pk = IssuerPublicKey::from(&sk);
    (sk, pk)
}

/// Pověření, které vydavatel předá držiteli.
pub struct Credential {
    pub blinding: BlsScalar,
    pub commitment: BlsScalar,
    pub signature: IssuerSignature,
}

/// Vydavatel zná atributy, zvolí blinding r, spočítá C a podepíše ho.
pub fn issue<const N: usize, R: RngCore + CryptoRng>(
    rng: &mut R,
    sk: &IssuerSecretKey,
    attributes: &[BlsScalar; N],
) -> Credential {
    let blinding = random_scalar(rng);
    let commitment = crate::disclosure::commit(attributes, &blinding);
    let signature = sk.sign(rng, commitment);
    Credential { blinding, commitment, signature }
}

// --- Držitel a ověřovatel ---

/// Veřejné vstupy: x, y klíče vydavatele a dvojice (s_i, d_i) pro každý atribut.
pub fn public_inputs<const N: usize>(
    issuer_pk: &IssuerPublicKey,
    revealed: &BTreeMap<usize, BlsScalar>,
) -> Vec<BlsScalar> {
    let affine = JubJubAffine::from(*issuer_pk.as_ref());
    let mut pi = Vec::with_capacity(2 + 2 * N);
    pi.push(affine.get_u());
    pi.push(affine.get_v());
    for i in 0..N {
        match revealed.get(&i) {
            Some(v) => {
                pi.push(BlsScalar::one());
                pi.push(*v);
            }
            None => {
                pi.push(BlsScalar::zero());
                pi.push(BlsScalar::zero());
            }
        }
    }
    pi
}

pub fn compile<const N: usize>(pp: &PublicParameters) -> Result<(Prover, Verifier), Error> {
    Compiler::compile::<CredentialCircuit<N>>(pp, LABEL)
}

/// Holder: důkaz s odhalením atributů na indexech `revealed`.
/// Indexy mimo rozsah 0..N se ignorují, hlídá je volající.
pub fn prove<const N: usize, R: RngCore + CryptoRng>(
    prover: &Prover,
    rng: &mut R,
    attributes: &[BlsScalar; N],
    blinding: &BlsScalar,
    signature: &IssuerSignature,
    issuer_pk: &IssuerPublicKey,
    revealed: &BTreeSet<usize>,
) -> Result<(Proof, Vec<BlsScalar>), Error> {
    let mut flags = [false; N];
    for &i in revealed {
        if i < N {
            flags[i] = true;
        }
    }
    let circuit = CredentialCircuit::<N> {
        attributes: *attributes,
        blinding: *blinding,
        signature_u: *signature.u(),
        signature_r: *signature.R(),
        issuer_pk: *issuer_pk.as_ref(),
        revealed: flags,
    };
    prover.prove(rng, &circuit)
}

/// Verifier: potřebuje jen důkaz, veřejný klíč vydavatele a odhalené hodnoty.
pub fn verify<const N: usize>(
    verifier: &Verifier,
    proof: &Proof,
    issuer_pk: &IssuerPublicKey,
    revealed: &BTreeMap<usize, BlsScalar>,
) -> Result<(), Error> {
    verifier.verify(proof, &public_inputs::<N>(issuer_pk, revealed))
}

// --- Serializace klíčů a podpisu ---

pub fn secret_key_to_bytes(sk: &IssuerSecretKey) -> Vec<u8> {
    sk.to_bytes().to_vec()
}

pub fn secret_key_from_bytes(bytes: &[u8]) -> Result<IssuerSecretKey, dusk_bytes::Error> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| dusk_bytes::Error::InvalidData)?;
    IssuerSecretKey::from_bytes(&arr).map_err(|_| dusk_bytes::Error::InvalidData)
}

pub fn public_key_to_bytes(pk: &IssuerPublicKey) -> Vec<u8> {
    pk.to_bytes().to_vec()
}

/// Dekóduje klíč a ověří, že je na křivce, v podskupině prvočíselného řádu a není identita.
pub fn public_key_from_bytes(bytes: &[u8]) -> Result<IssuerPublicKey, dusk_bytes::Error> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| dusk_bytes::Error::InvalidData)?;
    let pk = IssuerPublicKey::from_bytes(&arr)?;
    if !pk.is_valid() {
        return Err(dusk_bytes::Error::InvalidData);
    }
    Ok(pk)
}

pub fn signature_to_bytes(sig: &IssuerSignature) -> Vec<u8> {
    sig.to_bytes().to_vec()
}

pub fn signature_from_bytes(bytes: &[u8]) -> Result<IssuerSignature, dusk_bytes::Error> {
    let arr: [u8; 64] = bytes.try_into().map_err(|_| dusk_bytes::Error::InvalidData)?;
    IssuerSignature::from_bytes(&arr).map_err(|_| dusk_bytes::Error::InvalidData)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{setup_srs, string_to_scalar};
    use rand_core::OsRng;
    use std::sync::OnceLock;

    const N: usize = ATTRIBUTES;

    fn attrs() -> [BlsScalar; N] {
        [
            "given_name: Jan",
            "family_name: Novak",
            "birth_date: 1999-05-12",
            "nationality: CZ",
            "age_over_18: true",
        ]
        .map(|s| string_to_scalar(s))
    }

    /// Zkompiluje se jednou pro všechny testy. Zkouší rostoucí SRS a vypíše nejmenší, které stačí.
    fn keys() -> &'static (Prover, Verifier) {
        static KEYS: OnceLock<(Prover, Verifier)> = OnceLock::new();
        KEYS.get_or_init(|| {
            for log2 in 12..=17 {
                let pp = setup_srs(&mut OsRng, log2).expect("SRS");
                if let Ok(k) = compile::<N>(&pp) {
                    eprintln!("CREDENTIAL: nejmenší dostačující SRS = 2^{log2}");
                    return k;
                }
            }
            panic!("obvod se nevešel ani do 2^17");
        })
    }

    fn revealed_map(a: &[BlsScalar; N], idx: &[usize]) -> BTreeMap<usize, BlsScalar> {
        idx.iter().map(|&i| (i, a[i])).collect()
    }

    fn set(idx: &[usize]) -> BTreeSet<usize> {
        idx.iter().copied().collect()
    }

    #[test]
    fn valid_credential_disclosure_verifies() {
        let (prover, verifier) = keys();
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let cred = issue::<N, _>(&mut OsRng, &sk, &a);
        let idx = [0usize, 4];

        let (proof, pi) = prove::<N, _>(
            prover, &mut OsRng, &a, &cred.blinding, &cred.signature, &pk, &set(&idx),
        )
        .expect("prove");

        assert_eq!(pi, public_inputs::<N>(&pk, &revealed_map(&a, &idx)));
        // C ani podpis nejsou mezi veřejnými vstupy (2 pro klíč + 2 na atribut)
        assert_eq!(pi.len(), 2 + 2 * N);
        assert!(!pi.contains(&cred.commitment));
        verify::<N>(verifier, &proof, &pk, &revealed_map(&a, &idx)).expect("verify");
    }

    #[test]
    fn proof_is_rejected_under_a_different_issuer_key() {
        let (prover, verifier) = keys();
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let (_, other_pk) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let cred = issue::<N, _>(&mut OsRng, &sk, &a);
        let (proof, _) = prove::<N, _>(
            prover, &mut OsRng, &a, &cred.blinding, &cred.signature, &pk, &set(&[0, 4]),
        )
        .unwrap();
        assert!(verify::<N>(verifier, &proof, &other_pk, &revealed_map(&a, &[0, 4])).is_err());
    }

    #[test]
    fn self_signed_credential_is_rejected() {
        // Útočník si vystaví vlastní podpis na vlastní atributy a tváří se jako držitel
        // pověření od skutečného vydavatele.
        let (prover, verifier) = keys();
        let (_, issuer_pk) = issuer_keygen(&mut OsRng);
        let (attacker_sk, _) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let forged = issue::<N, _>(&mut OsRng, &attacker_sk, &a);

        let rejected = match prove::<N, _>(
            prover, &mut OsRng, &a, &forged.blinding, &forged.signature, &issuer_pk, &set(&[0, 4]),
        ) {
            Err(_) => true,
            Ok((proof, _)) => verify::<N>(verifier, &proof, &issuer_pk, &revealed_map(&a, &[0, 4])).is_err(),
        };
        assert!(rejected, "pověření podepsané cizím klíčem se nesmí ověřit");
    }

    #[test]
    fn forged_disclosed_value_is_rejected() {
        let (prover, verifier) = keys();
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let cred = issue::<N, _>(&mut OsRng, &sk, &a);
        let (proof, _) = prove::<N, _>(
            prover, &mut OsRng, &a, &cred.blinding, &cred.signature, &pk, &set(&[0, 4]),
        )
        .unwrap();
        let mut forged = revealed_map(&a, &[0, 4]);
        forged.insert(4, string_to_scalar("age_over_18: false"));
        assert!(verify::<N>(verifier, &proof, &pk, &forged).is_err());
    }

    #[test]
    fn two_presentations_of_one_credential_are_unlinkable_by_public_data() {
        let (prover, _) = keys();
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let cred = issue::<N, _>(&mut OsRng, &sk, &a);
        let prove_once = || {
            prove::<N, _>(prover, &mut OsRng, &a, &cred.blinding, &cred.signature, &pk, &set(&[0]))
                .unwrap()
        };
        let (p1, pi1) = prove_once();
        let (p2, pi2) = prove_once();
        assert_eq!(pi1, pi2, "veřejné vstupy se mají shodovat (jen klíč vydavatele a odhalené hodnoty)");
        assert_ne!(crate::proof_to_bytes(&p1), crate::proof_to_bytes(&p2));
    }

    #[test]
    fn any_subset_works_with_one_compiled_circuit() {
        let (prover, verifier) = keys();
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let a = attrs();
        let cred = issue::<N, _>(&mut OsRng, &sk, &a);
        for idx in [vec![], vec![0, 1, 2, 3, 4]] {
            let (proof, _) = prove::<N, _>(
                prover, &mut OsRng, &a, &cred.blinding, &cred.signature, &pk, &set(&idx),
            )
            .unwrap();
            verify::<N>(verifier, &proof, &pk, &revealed_map(&a, &idx))
                .unwrap_or_else(|e| panic!("podmnožina {idx:?} neprošla: {e:?}"));
        }
    }

    #[test]
    fn key_and_signature_bytes_roundtrip_and_reject_garbage() {
        let (sk, pk) = issuer_keygen(&mut OsRng);
        let cred = issue::<N, _>(&mut OsRng, &sk, &attrs());
        assert!(secret_key_from_bytes(&secret_key_to_bytes(&sk)).is_ok());
        assert!(public_key_from_bytes(&public_key_to_bytes(&pk)).is_ok());
        assert!(signature_from_bytes(&signature_to_bytes(&cred.signature)).is_ok());
        assert!(public_key_from_bytes(&[1, 2, 3]).is_err());
        assert!(signature_from_bytes(&[0u8; 10]).is_err());
        // identita (y = 1) není platný klíč vydavatele
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(public_key_from_bytes(&identity).is_err());
    }
}
