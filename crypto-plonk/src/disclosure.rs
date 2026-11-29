//! Krok 2: selektivní odhalení atributů srovnatelné s BBS.
//!
//! Tvrzení: „Znám atributy m_0..m_{N-1} a blinding r tak, že
//! C = Poseidon(m_0, …, m_{N-1}, r), a pro každý index i, který odhaluji,
//! se m_i rovná veřejné hodnotě d_i.“
//!
//! Tvar obvodu je pevný a nezávisí na tom, které atributy se odhalují. Každý
//! atribut má veřejný selektor s_i (0/1) a veřejnou hodnotu d_i, takže jeden
//! zkompilovaný obvod obslouží libovolnou podmnožinu, stejně jako u BBS.
//!
//! Poznámka k soukromí: dokud je závazek C veřejný vstup, je to jednoznačný
//! identifikátor držitele. Krok 3 do obvodu přidá ověření podpisu issuera,
//! díky čemuž může C zůstat soukromé.

use std::collections::{BTreeMap, BTreeSet};

use dusk_plonk::prelude::{Circuit, Compiler, Composer, Constraint, Error, Witness};
use dusk_poseidon::{Domain, Hash, HashGadget};
use rand_core::{CryptoRng, RngCore};

use crate::{BlsScalar, Proof, Prover, PublicParameters, Verifier};

/// Počet atributů, se kterým pracuje FFI (stejných pět jako u BBS testu).
pub const ATTRIBUTES: usize = 5;

const LABEL: &[u8] = b"eudi-crypto-tester/disclosure/v1";

#[derive(Debug)]
pub struct DisclosureCircuit<const N: usize> {
    attributes: [BlsScalar; N],
    blinding: BlsScalar,
    commitment: BlsScalar,
    revealed: [bool; N],
}

impl<const N: usize> Default for DisclosureCircuit<N> {
    fn default() -> Self {
        Self {
            attributes: [BlsScalar::zero(); N],
            blinding: BlsScalar::zero(),
            commitment: BlsScalar::zero(),
            revealed: [false; N],
        }
    }
}

impl<const N: usize> Circuit for DisclosureCircuit<N> {
    fn circuit(&self, composer: &mut Composer) -> Result<(), Error> {
        // Soukromí svědci: atributy a blinding
        let mut inputs: Vec<Witness> = Vec::with_capacity(N + 1);
        for a in &self.attributes {
            inputs.push(composer.append_witness(*a));
        }
        inputs.push(composer.append_witness(self.blinding));

        // Veřejné vstupy v pevném pořadí: C, pak dvojice (s_i, d_i) pro každé i
        let commitment = composer.append_public(self.commitment);

        for i in 0..N {
            let (flag, value) = if self.revealed[i] {
                (BlsScalar::one(), self.attributes[i])
            } else {
                (BlsScalar::zero(), BlsScalar::zero())
            };
            let selector = composer.append_public(flag);
            let disclosed = composer.append_public(value);

            // s_i ∈ {0, 1}
            composer.component_boolean(selector);
            // s_i * (m_i - d_i) = 0, takže odhalená hodnota musí sedět s atributem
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

        let digest = HashGadget::digest(composer, Domain::Other, &inputs);
        composer.assert_equal(digest[0], commitment);
        Ok(())
    }
}

/// Nativní závazek C = Poseidon(m_0, …, m_{N-1}, r).
pub fn commit<const N: usize>(attributes: &[BlsScalar; N], blinding: &BlsScalar) -> BlsScalar {
    let mut input = Vec::with_capacity(N + 1);
    input.extend_from_slice(attributes);
    input.push(*blinding);
    Hash::digest(Domain::Other, &input)[0]
}

/// Veřejné vstupy, které si verifier sestaví sám z C a odhalených hodnot.
pub fn public_inputs<const N: usize>(
    commitment: &BlsScalar,
    revealed: &BTreeMap<usize, BlsScalar>,
) -> Vec<BlsScalar> {
    let mut pi = Vec::with_capacity(1 + 2 * N);
    pi.push(*commitment);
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
    Compiler::compile::<DisclosureCircuit<N>>(pp, LABEL)
}

/// Holder: důkaz s odhalením atributů na indexech `revealed`.
/// Indexy mimo rozsah 0..N se ignorují, hlídá je volající.
pub fn prove<const N: usize, R: RngCore + CryptoRng>(
    prover: &Prover,
    rng: &mut R,
    attributes: &[BlsScalar; N],
    blinding: &BlsScalar,
    revealed: &BTreeSet<usize>,
) -> Result<(Proof, Vec<BlsScalar>), Error> {
    let mut flags = [false; N];
    for &i in revealed {
        if i < N {
            flags[i] = true;
        }
    }
    let circuit = DisclosureCircuit::<N> {
        attributes: *attributes,
        blinding: *blinding,
        commitment: commit(attributes, blinding),
        revealed: flags,
    };
    prover.prove(rng, &circuit)
}

/// Verifier: potřebuje jen závazek, odhalené hodnoty a důkaz.
pub fn verify<const N: usize>(
    verifier: &Verifier,
    proof: &Proof,
    commitment: &BlsScalar,
    revealed: &BTreeMap<usize, BlsScalar>,
) -> Result<(), Error> {
    verifier.verify(proof, &public_inputs::<N>(commitment, revealed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{random_scalar, setup_srs, string_to_scalar};
    use rand_core::OsRng;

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

    fn keys() -> (Prover, Verifier) {
        let pp = setup_srs(&mut OsRng, 12).expect("SRS");
        compile::<N>(&pp).expect("compile (možná je potřeba větší SRS)")
    }

    fn revealed_map(a: &[BlsScalar; N], idx: &[usize]) -> BTreeMap<usize, BlsScalar> {
        idx.iter().map(|&i| (i, a[i])).collect()
    }

    #[test]
    fn disclosing_zero_and_four_verifies() {
        let (prover, verifier) = keys();
        let a = attrs();
        let r = random_scalar(&mut OsRng);
        let c = commit(&a, &r);
        let idx = [0usize, 4];

        let (proof, pi) = prove::<N, _>(
            &prover, &mut OsRng, &a, &r, &idx.iter().copied().collect(),
        )
        .expect("prove");

        // pořadí veřejných vstupů z provera je přesně to, co si složí verifier
        assert_eq!(pi, public_inputs::<N>(&c, &revealed_map(&a, &idx)));
        verify::<N>(&verifier, &proof, &c, &revealed_map(&a, &idx)).expect("verify");
    }

    #[test]
    fn any_subset_works_with_one_compiled_circuit() {
        let (prover, verifier) = keys();
        let a = attrs();
        let r = random_scalar(&mut OsRng);
        let c = commit(&a, &r);
        for idx in [vec![], vec![0, 4], vec![1, 2, 3], vec![0, 1, 2, 3, 4]] {
            let set: BTreeSet<usize> = idx.iter().copied().collect();
            let (proof, _) = prove::<N, _>(&prover, &mut OsRng, &a, &r, &set).unwrap();
            verify::<N>(&verifier, &proof, &c, &revealed_map(&a, &idx))
                .unwrap_or_else(|e| panic!("podmnožina {idx:?} neprošla: {e:?}"));
        }
    }

    #[test]
    fn forged_disclosed_value_is_rejected() {
        let (prover, verifier) = keys();
        let a = attrs();
        let r = random_scalar(&mut OsRng);
        let c = commit(&a, &r);
        let (proof, _) =
            prove::<N, _>(&prover, &mut OsRng, &a, &r, &[0, 4].into_iter().collect()).unwrap();

        let mut forged = revealed_map(&a, &[0, 4]);
        forged.insert(4, string_to_scalar("age_over_18: false"));
        assert!(verify::<N>(&verifier, &proof, &c, &forged).is_err());
    }

    #[test]
    fn wrong_commitment_is_rejected() {
        let (prover, verifier) = keys();
        let a = attrs();
        let r = random_scalar(&mut OsRng);
        let (proof, _) =
            prove::<N, _>(&prover, &mut OsRng, &a, &r, &[0, 4].into_iter().collect()).unwrap();

        let other = commit(&a, &random_scalar(&mut OsRng));
        assert!(verify::<N>(&verifier, &proof, &other, &revealed_map(&a, &[0, 4])).is_err());
    }

    #[test]
    fn hidden_attribute_cannot_be_claimed_as_revealed() {
        let (prover, verifier) = keys();
        let a = attrs();
        let r = random_scalar(&mut OsRng);
        let c = commit(&a, &r);
        // holder odhalil jen atribut 0, verifier se tváří, že byl odhalen i atribut 1
        let (proof, _) =
            prove::<N, _>(&prover, &mut OsRng, &a, &r, &[0].into_iter().collect()).unwrap();
        assert!(verify::<N>(&verifier, &proof, &c, &revealed_map(&a, &[0, 1])).is_err());
    }
}
