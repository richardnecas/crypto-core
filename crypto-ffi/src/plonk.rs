//! FFI pro PLONK (`crypto-plonk`). Na rozdíl od BBS je tady stavový objekt:
//! SRS a zkompilované klíče zůstávají v Rustu, takže se při každém volání
//! nedeserializují tisíce bodů a měření času není zkreslené.
//! Časy jsou v mikrosekundách, protože verifikace trvá jednotky milisekund.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use crypto_plonk::credential;
use crypto_plonk::disclosure::{self, ATTRIBUTES};
use crypto_plonk::{
    preimage, proof_from_bytes, proof_to_bytes, random_scalar, scalar_from_bytes,
    scalars_from_bytes, scalars_to_bytes, string_to_scalar, BlsScalar, OsRng, PlonkError, Prover,
    PublicParameters, Verifier, MAX_LOG2_DEGREE, MIN_LOG2_DEGREE,
};

use crate::{CryptoError, RevealedAttribute};

#[derive(uniffi::Record)]
pub struct PlonkSrsResult {
    pub max_degree: u64,
    pub srs_size_bytes: u64,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkCompileResult {
    pub prover_key_size_bytes: u64,
    pub verifier_key_size_bytes: u64,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkProofResult {
    pub proof_bytes: Vec<u8>,
    /// Zřetězené 32bajtové prvky pole, předávají se verifieru spolu s důkazem.
    pub public_inputs_bytes: Vec<u8>,
    pub proof_size_bytes: u64,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkCommitmentResult {
    /// Veřejný závazek C (32 B), posílá se verifieru.
    pub commitment_bytes: Vec<u8>,
    /// Soukromý blinding r (32 B), zůstává u držitele.
    pub blinding_bytes: Vec<u8>,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkIssuerKeysResult {
    pub secret_key_bytes: Vec<u8>,
    pub public_key_bytes: Vec<u8>,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkCredentialResult {
    /// Soukromý blinding r (32 B), zůstává u držitele.
    pub blinding_bytes: Vec<u8>,
    /// Závazek C (32 B). Je jen informativní, do důkazu ani k verifieru nejde.
    pub commitment_bytes: Vec<u8>,
    /// Podpis vydavatele na C (64 B), držitel ho dokazuje uvnitř obvodu.
    pub signature_bytes: Vec<u8>,
    pub signature_size_bytes: u64,
    pub execution_time_us: u64,
}

#[derive(uniffi::Record)]
pub struct PlonkVerifyResult {
    pub is_valid: bool,
    pub execution_time_us: u64,
}

#[derive(Default)]
struct State {
    pp: Option<PublicParameters>,
    preimage: Option<(Prover, Verifier)>,
    disclosure: Option<(Prover, Verifier)>,
    credential: Option<(Prover, Verifier)>,
}

#[derive(uniffi::Object)]
pub struct PlonkSession {
    state: Mutex<State>,
}

fn plonk_err(e: PlonkError) -> CryptoError {
    CryptoError::PlonkError(format!("{e:?}"))
}

fn ser_err(e: impl std::fmt::Debug) -> CryptoError {
    CryptoError::SerializationError(format!("{e:?}"))
}

/// Řetězcová tvrzení (stejná jako u BBS) -> prvky pole. Počet je pevný.
fn to_attributes(claims: &[String]) -> Result<[BlsScalar; ATTRIBUTES], CryptoError> {
    if claims.len() != ATTRIBUTES {
        return Err(CryptoError::InvalidInput(format!(
            "Očekává se právě {ATTRIBUTES} atributů, dostal jsem {}",
            claims.len()
        )));
    }
    let mut out = [BlsScalar::zero(); ATTRIBUTES];
    for (slot, claim) in out.iter_mut().zip(claims) {
        *slot = string_to_scalar(claim);
    }
    Ok(out)
}

fn check_index(index: u32) -> Result<usize, CryptoError> {
    let i = index as usize;
    if i >= ATTRIBUTES {
        return Err(CryptoError::InvalidInput(format!(
            "Index {index} je mimo rozsah (počet atributů: {ATTRIBUTES})"
        )));
    }
    Ok(i)
}

/// Klíč vydavatele se dekóduje a zkontroluje (na křivce, v podskupině, není identita).
fn parse_issuer_pk(bytes: &[u8]) -> Result<credential::IssuerPublicKey, CryptoError> {
    credential::public_key_from_bytes(bytes)
        .map_err(|_| CryptoError::InvalidInput("Neplatný veřejný klíč vydavatele".into()))
}

fn micros(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

impl PlonkSession {
    fn lock(&self) -> Result<MutexGuard<'_, State>, CryptoError> {
        self.state
            .lock()
            .map_err(|_| CryptoError::InvalidInput("Interní stav relace je poškozený".into()))
    }
}

#[uniffi::export]
impl PlonkSession {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
        })
    }

    /// Vygeneruje testovací SRS o velikosti 2^`log2_degree`. Nepoužitelné pro ostrý provoz.
    pub fn setup_srs(&self, log2_degree: u32) -> Result<PlonkSrsResult, CryptoError> {
        if !(MIN_LOG2_DEGREE..=MAX_LOG2_DEGREE).contains(&log2_degree) {
            return Err(CryptoError::InvalidInput(format!(
                "log2_degree musí být v rozmezí {MIN_LOG2_DEGREE}..={MAX_LOG2_DEGREE}"
            )));
        }
        let start = Instant::now();
        let pp = crypto_plonk::setup_srs(&mut OsRng, log2_degree).map_err(plonk_err)?;
        let elapsed = micros(start);

        let result = PlonkSrsResult {
            max_degree: pp.max_degree() as u64,
            srs_size_bytes: pp.to_var_bytes().len() as u64,
            execution_time_us: elapsed,
        };
        let mut st = self.lock()?;
        st.pp = Some(pp);
        st.preimage = None; // klíče patří k původnímu SRS
        st.disclosure = None;
        st.credential = None;
        Ok(result)
    }

    /// Krok 1: zkompiluje obvod „znám x, že Poseidon(x) = h“ do klíčů provera a verifiera.
    pub fn compile_preimage(&self) -> Result<PlonkCompileResult, CryptoError> {
        let mut st = self.lock()?;
        let pp = st
            .pp
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej setupSrs".into()))?;

        let start = Instant::now();
        let (prover, verifier) = preimage::compile(pp).map_err(plonk_err)?;
        let elapsed = micros(start);

        let result = PlonkCompileResult {
            prover_key_size_bytes: prover.to_bytes().len() as u64,
            verifier_key_size_bytes: verifier.to_bytes().len() as u64,
            execution_time_us: elapsed,
        };
        st.preimage = Some((prover, verifier));
        Ok(result)
    }

    pub fn prove_preimage(&self, secret: String) -> Result<PlonkProofResult, CryptoError> {
        let st = self.lock()?;
        let (prover, _) = st
            .preimage
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compilePreimage".into()))?;
        let x = string_to_scalar(&secret);

        let start = Instant::now();
        let (proof, public_inputs) = preimage::prove(prover, &mut OsRng, x).map_err(plonk_err)?;
        let elapsed = micros(start);

        let proof_bytes = proof_to_bytes(&proof);
        Ok(PlonkProofResult {
            proof_size_bytes: proof_bytes.len() as u64,
            proof_bytes,
            public_inputs_bytes: scalars_to_bytes(&public_inputs),
            execution_time_us: elapsed,
        })
    }

    pub fn verify_preimage(
        &self,
        proof_bytes: Vec<u8>,
        public_inputs_bytes: Vec<u8>,
    ) -> Result<PlonkVerifyResult, CryptoError> {
        let proof = proof_from_bytes(&proof_bytes).map_err(ser_err)?;
        let public_inputs = scalars_from_bytes(&public_inputs_bytes).map_err(ser_err)?;

        let st = self.lock()?;
        let (_, verifier) = st
            .preimage
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compilePreimage".into()))?;

        let start = Instant::now();
        let res = preimage::verify(verifier, &proof, &public_inputs);
        let elapsed = micros(start);

        Ok(PlonkVerifyResult {
            is_valid: res.is_ok(),
            execution_time_us: elapsed,
        })
    }

    // --- Krok 2: selektivní odhalení atributů (srovnatelné s BBS) ---

    /// Zkompiluje obvod odhalení pro pevný počet atributů. Jeden zkompilovaný obvod
    /// obslouží libovolnou podmnožinu odhalených atributů.
    pub fn compile_disclosure(&self) -> Result<PlonkCompileResult, CryptoError> {
        let mut st = self.lock()?;
        let pp = st
            .pp
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej setupSrs".into()))?;

        let start = Instant::now();
        let (prover, verifier) = disclosure::compile::<ATTRIBUTES>(pp).map_err(plonk_err)?;
        let elapsed = micros(start);

        let result = PlonkCompileResult {
            prover_key_size_bytes: prover.to_bytes().len() as u64,
            verifier_key_size_bytes: verifier.to_bytes().len() as u64,
            execution_time_us: elapsed,
        };
        st.disclosure = Some((prover, verifier));
        Ok(result)
    }

    /// Issuer/holder: závazek C = Poseidon(atributy, r) s náhodným blindingem r.
    pub fn commit_attributes(
        &self,
        claims: Vec<String>,
    ) -> Result<PlonkCommitmentResult, CryptoError> {
        let attributes = to_attributes(&claims)?;

        let start = Instant::now();
        let blinding = random_scalar(&mut OsRng);
        let commitment = disclosure::commit(&attributes, &blinding);
        let elapsed = micros(start);

        Ok(PlonkCommitmentResult {
            commitment_bytes: scalars_to_bytes(&[commitment]),
            blinding_bytes: scalars_to_bytes(&[blinding]),
            execution_time_us: elapsed,
        })
    }

    /// Holder: důkaz s odhalením atributů na zadaných indexech.
    pub fn prove_disclosure(
        &self,
        claims: Vec<String>,
        blinding_bytes: Vec<u8>,
        revealed_indices: Vec<u32>,
    ) -> Result<PlonkProofResult, CryptoError> {
        let attributes = to_attributes(&claims)?;
        let blinding = scalar_from_bytes(&blinding_bytes).map_err(ser_err)?;
        let revealed: BTreeSet<usize> = revealed_indices
            .into_iter()
            .map(check_index)
            .collect::<Result<_, _>>()?;

        let st = self.lock()?;
        let (prover, _) = st
            .disclosure
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compileDisclosure".into()))?;

        let start = Instant::now();
        let (proof, public_inputs) = disclosure::prove::<ATTRIBUTES, _>(
            prover, &mut OsRng, &attributes, &blinding, &revealed,
        )
            .map_err(plonk_err)?;
        let elapsed = micros(start);

        let proof_bytes = proof_to_bytes(&proof);
        Ok(PlonkProofResult {
            proof_size_bytes: proof_bytes.len() as u64,
            proof_bytes,
            public_inputs_bytes: scalars_to_bytes(&public_inputs),
            execution_time_us: elapsed,
        })
    }

    /// Verifier: z veřejného závazku a odhalených atributů si sestaví veřejné vstupy sám.
    pub fn verify_disclosure(
        &self,
        proof_bytes: Vec<u8>,
        commitment_bytes: Vec<u8>,
        revealed_attributes: Vec<RevealedAttribute>,
    ) -> Result<PlonkVerifyResult, CryptoError> {
        let proof = proof_from_bytes(&proof_bytes).map_err(ser_err)?;
        let commitment = scalar_from_bytes(&commitment_bytes).map_err(ser_err)?;
        let mut revealed = BTreeMap::new();
        for attr in revealed_attributes {
            revealed.insert(check_index(attr.index)?, string_to_scalar(&attr.value));
        }

        let st = self.lock()?;
        let (_, verifier) = st
            .disclosure
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compileDisclosure".into()))?;

        let start = Instant::now();
        let res = disclosure::verify::<ATTRIBUTES>(verifier, &proof, &commitment, &revealed);
        let elapsed = micros(start);

        Ok(PlonkVerifyResult {
            is_valid: res.is_ok(),
            execution_time_us: elapsed,
        })
    }

    // --- Krok 3: odhalení atributů s podpisem vydavatele ověřeným v obvodu ---
    // Žádné BBS: vydavatel podepisuje Schnorrovým podpisem nad JubJub.
    // Obvod je větší, pro `compileCredential` je potřeba SRS alespoň 2^13.

    /// Vydavatel: nový pár klíčů (jubjub-schnorr).
    pub fn issuer_keygen(&self) -> Result<PlonkIssuerKeysResult, CryptoError> {
        let start = Instant::now();
        let (sk, pk) = credential::issuer_keygen(&mut OsRng);
        let elapsed = micros(start);
        Ok(PlonkIssuerKeysResult {
            secret_key_bytes: credential::secret_key_to_bytes(&sk),
            public_key_bytes: credential::public_key_to_bytes(&pk),
            execution_time_us: elapsed,
        })
    }

    /// Vydavatel: zvolí blinding, spočítá závazek C a podepíše ho (obdoba `ffiBbsSign`).
    pub fn issue_credential(
        &self,
        claims: Vec<String>,
        secret_key_bytes: Vec<u8>,
    ) -> Result<PlonkCredentialResult, CryptoError> {
        let attributes = to_attributes(&claims)?;
        let sk = credential::secret_key_from_bytes(&secret_key_bytes).map_err(ser_err)?;

        let start = Instant::now();
        let cred = credential::issue::<ATTRIBUTES, _>(&mut OsRng, &sk, &attributes);
        let elapsed = micros(start);

        let signature_bytes = credential::signature_to_bytes(&cred.signature);
        Ok(PlonkCredentialResult {
            blinding_bytes: scalars_to_bytes(&[cred.blinding]),
            commitment_bytes: scalars_to_bytes(&[cred.commitment]),
            signature_size_bytes: signature_bytes.len() as u64,
            signature_bytes,
            execution_time_us: elapsed,
        })
    }

    pub fn compile_credential(&self) -> Result<PlonkCompileResult, CryptoError> {
        let mut st = self.lock()?;
        let pp = st
            .pp
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej setupSrs".into()))?;

        let start = Instant::now();
        let (prover, verifier) = credential::compile::<ATTRIBUTES>(pp).map_err(plonk_err)?;
        let elapsed = micros(start);

        let result = PlonkCompileResult {
            prover_key_size_bytes: prover.to_bytes().len() as u64,
            verifier_key_size_bytes: verifier.to_bytes().len() as u64,
            execution_time_us: elapsed,
        };
        st.credential = Some((prover, verifier));
        Ok(result)
    }

    /// Holder: důkaz znalosti pověření podepsaného vydavatelem (obdoba `ffiBbsProve`).
    pub fn prove_credential(
        &self,
        claims: Vec<String>,
        blinding_bytes: Vec<u8>,
        signature_bytes: Vec<u8>,
        issuer_public_key_bytes: Vec<u8>,
        revealed_indices: Vec<u32>,
    ) -> Result<PlonkProofResult, CryptoError> {
        let attributes = to_attributes(&claims)?;
        let blinding = scalar_from_bytes(&blinding_bytes).map_err(ser_err)?;
        let signature = credential::signature_from_bytes(&signature_bytes).map_err(ser_err)?;
        let issuer_pk = parse_issuer_pk(&issuer_public_key_bytes)?;
        let revealed: BTreeSet<usize> = revealed_indices
            .into_iter()
            .map(check_index)
            .collect::<Result<_, _>>()?;

        let st = self.lock()?;
        let (prover, _) = st
            .credential
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compileCredential".into()))?;

        let start = Instant::now();
        let (proof, public_inputs) = credential::prove::<ATTRIBUTES, _>(
            prover, &mut OsRng, &attributes, &blinding, &signature, &issuer_pk, &revealed,
        )
            .map_err(plonk_err)?;
        let elapsed = micros(start);

        let proof_bytes = proof_to_bytes(&proof);
        Ok(PlonkProofResult {
            proof_size_bytes: proof_bytes.len() as u64,
            proof_bytes,
            public_inputs_bytes: scalars_to_bytes(&public_inputs),
            execution_time_us: elapsed,
        })
    }

    /// Verifier: jen důkaz, veřejný klíč vydavatele a odhalené atributy (obdoba `ffiBbsVerify`).
    pub fn verify_credential(
        &self,
        proof_bytes: Vec<u8>,
        issuer_public_key_bytes: Vec<u8>,
        revealed_attributes: Vec<RevealedAttribute>,
    ) -> Result<PlonkVerifyResult, CryptoError> {
        let proof = proof_from_bytes(&proof_bytes).map_err(ser_err)?;
        let issuer_pk = parse_issuer_pk(&issuer_public_key_bytes)?;
        let mut revealed = BTreeMap::new();
        for attr in revealed_attributes {
            revealed.insert(check_index(attr.index)?, string_to_scalar(&attr.value));
        }

        let st = self.lock()?;
        let (_, verifier) = st
            .credential
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidInput("Nejdřív zavolej compileCredential".into()))?;

        let start = Instant::now();
        let res = credential::verify::<ATTRIBUTES>(verifier, &proof, &issuer_pk, &revealed);
        let elapsed = micros(start);

        Ok(PlonkVerifyResult {
            is_valid: res.is_ok(),
            execution_time_us: elapsed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready_session() -> Arc<PlonkSession> {
        let s = PlonkSession::new();
        s.setup_srs(12).expect("SRS");
        s.compile_preimage().expect("compile");
        s
    }

    #[test]
    fn plonk_ffi_end_to_end_flow() {
        let s = PlonkSession::new();
        let srs = s.setup_srs(12).unwrap();
        let comp = s.compile_preimage().unwrap();
        let proof = s.prove_preimage("tajne heslo".into()).unwrap();
        let ver = s
            .verify_preimage(proof.proof_bytes.clone(), proof.public_inputs_bytes.clone())
            .unwrap();

        println!(
            "SRS 2^12: {} us ({} B) | compile: {} us (pk {} B, vk {} B) | prove: {} us, důkaz {} B | verify: {} us",
            srs.execution_time_us, srs.srs_size_bytes, comp.execution_time_us,
            comp.prover_key_size_bytes, comp.verifier_key_size_bytes,
            proof.execution_time_us, proof.proof_size_bytes, ver.execution_time_us
        );
        assert!(ver.is_valid);
        assert_eq!(proof.public_inputs_bytes.len(), 32);
    }

    #[test]
    fn plonk_ffi_rejects_wrong_public_input() {
        let s = ready_session();
        let proof = s.prove_preimage("a".into()).unwrap();
        let other = s.prove_preimage("b".into()).unwrap(); // jiný hash
        let res = s
            .verify_preimage(proof.proof_bytes, other.public_inputs_bytes)
            .unwrap();
        assert!(!res.is_valid);
    }

    #[test]
    fn plonk_ffi_reports_errors_instead_of_panicking() {
        let s = PlonkSession::new();
        assert!(matches!(s.compile_preimage(), Err(CryptoError::InvalidInput(_))));
        assert!(matches!(s.setup_srs(3), Err(CryptoError::InvalidInput(_))));
        assert!(matches!(s.setup_srs(99), Err(CryptoError::InvalidInput(_))));

        let s = ready_session();
        assert!(matches!(
            s.verify_preimage(vec![1, 2, 3], vec![0; 32]),
            Err(CryptoError::SerializationError(_))
        ));
    }
}

#[cfg(test)]
mod disclosure_tests {
    use super::*;

    fn claims() -> Vec<String> {
        [
            "given_name: Jan",
            "family_name: Novak",
            "birth_date: 1999-05-12",
            "nationality: CZ",
            "age_over_18: true",
        ]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn revealed(pairs: &[(u32, &str)]) -> Vec<RevealedAttribute> {
        pairs
            .iter()
            .map(|(i, v)| RevealedAttribute { index: *i, value: v.to_string() })
            .collect()
    }

    fn session() -> Arc<PlonkSession> {
        let s = PlonkSession::new();
        s.setup_srs(12).expect("SRS");
        s.compile_disclosure().expect("compile");
        s
    }

    #[test]
    fn plonk_ffi_disclosure_flow() {
        let s = PlonkSession::new();
        s.setup_srs(12).unwrap();
        let comp = s.compile_disclosure().unwrap();
        let c = s.commit_attributes(claims()).unwrap();
        let proof = s
            .prove_disclosure(claims(), c.blinding_bytes.clone(), vec![0, 4])
            .unwrap();
        let ver = s
            .verify_disclosure(
                proof.proof_bytes.clone(),
                c.commitment_bytes.clone(),
                revealed(&[(0, "given_name: Jan"), (4, "age_over_18: true")]),
            )
            .unwrap();

        println!(
            "DISCLOSURE (5 atributů, odhaleno 0 a 4): compile {} us (pk {} B, vk {} B) | commit {} us | prove {} us, důkaz {} B | verify {} us",
            comp.execution_time_us, comp.prover_key_size_bytes, comp.verifier_key_size_bytes,
            c.execution_time_us, proof.execution_time_us, proof.proof_size_bytes, ver.execution_time_us
        );
        assert!(ver.is_valid);
    }

    #[test]
    fn plonk_ffi_disclosure_rejects_forged_attribute() {
        let s = session();
        let c = s.commit_attributes(claims()).unwrap();
        let proof = s
            .prove_disclosure(claims(), c.blinding_bytes, vec![0, 4])
            .unwrap();
        let res = s
            .verify_disclosure(
                proof.proof_bytes,
                c.commitment_bytes,
                revealed(&[(0, "given_name: Jan"), (4, "age_over_18: false")]),
            )
            .unwrap();
        assert!(!res.is_valid);
    }

    #[test]
    fn plonk_ffi_disclosure_validates_input() {
        let s = session();
        let c = s.commit_attributes(claims()).unwrap();

        // špatný počet atributů
        assert!(matches!(
            s.commit_attributes(vec!["jen jeden".into()]),
            Err(CryptoError::InvalidInput(_))
        ));
        // index mimo rozsah u provera i u verifiera
        assert!(matches!(
            s.prove_disclosure(claims(), c.blinding_bytes.clone(), vec![0, 99]),
            Err(CryptoError::InvalidInput(_))
        ));
        let proof = s
            .prove_disclosure(claims(), c.blinding_bytes.clone(), vec![0])
            .unwrap();
        assert!(matches!(
            s.verify_disclosure(proof.proof_bytes, c.commitment_bytes, revealed(&[(99, "x")])),
            Err(CryptoError::InvalidInput(_))
        ));
        // blinding špatné délky
        assert!(matches!(
            s.prove_disclosure(claims(), vec![1, 2, 3], vec![0]),
            Err(CryptoError::SerializationError(_))
        ));
        // volání bez compileDisclosure
        let fresh = PlonkSession::new();
        fresh.setup_srs(12).unwrap();
        assert!(matches!(
            fresh.prove_disclosure(claims(), c.blinding_bytes, vec![0]),
            Err(CryptoError::InvalidInput(_))
        ));
    }

    /// Stejný řetězec musí dát u BBS (ark Fr) i u PLONK (BlsScalar) stejný prvek pole,
    /// jinak by srovnání obou schémat nad „stejnými atributy“ nedávalo smysl.
    #[test]
    fn attribute_encoding_matches_bbs() {
        for text in claims().iter().map(String::as_str).chain(["", "Jméno: Žofie ✓"]) {
            let ark_bytes = crate::to_bytes(&crypto_core::string_to_fr(text)).unwrap();
            let dusk_bytes = scalars_to_bytes(&[string_to_scalar(text)]);
            assert_eq!(ark_bytes, dusk_bytes, "rozdílné kódování pro {text:?}");
        }
    }
}

#[cfg(test)]
mod credential_tests {
    use super::*;

    fn claims() -> Vec<String> {
        [
            "given_name: Jan",
            "family_name: Novak",
            "birth_date: 1999-05-12",
            "nationality: CZ",
            "age_over_18: true",
        ]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn revealed(pairs: &[(u32, &str)]) -> Vec<RevealedAttribute> {
        pairs
            .iter()
            .map(|(i, v)| RevealedAttribute { index: *i, value: v.to_string() })
            .collect()
    }

    fn session() -> Arc<PlonkSession> {
        let s = PlonkSession::new();
        s.setup_srs(13).expect("SRS");
        s.compile_credential().expect("compile");
        s
    }

    #[test]
    fn plonk_ffi_credential_flow() {
        let s = PlonkSession::new();
        let srs = s.setup_srs(13).unwrap();
        let comp = s.compile_credential().unwrap();
        let keys = s.issuer_keygen().unwrap();
        let cred = s.issue_credential(claims(), keys.secret_key_bytes.clone()).unwrap();
        let proof = s
            .prove_credential(
                claims(),
                cred.blinding_bytes.clone(),
                cred.signature_bytes.clone(),
                keys.public_key_bytes.clone(),
                vec![0, 4],
            )
            .unwrap();
        let ver = s
            .verify_credential(
                proof.proof_bytes.clone(),
                keys.public_key_bytes.clone(),
                revealed(&[(0, "given_name: Jan"), (4, "age_over_18: true")]),
            )
            .unwrap();

        println!(
            "CREDENTIAL (5 atributů, odhaleno 0 a 4, podpis vydavatele v obvodu): SRS 2^13 {} us ({} B) | compile {} us (pk {} B, vk {} B) | keygen {} us | issue {} us (podpis {} B) | prove {} us, důkaz {} B | verify {} us",
            srs.execution_time_us, srs.srs_size_bytes, comp.execution_time_us,
            comp.prover_key_size_bytes, comp.verifier_key_size_bytes, keys.execution_time_us,
            cred.execution_time_us, cred.signature_size_bytes,
            proof.execution_time_us, proof.proof_size_bytes, ver.execution_time_us
        );
        assert!(ver.is_valid);
        // veřejné vstupy: 2 (klíč vydavatele) + 2 * 5 (selektor a hodnota), žádné C
        assert_eq!(proof.public_inputs_bytes.len(), 32 * (2 + 2 * ATTRIBUTES));
        assert!(!proof
            .public_inputs_bytes
            .chunks(32)
            .any(|c| c == cred.commitment_bytes.as_slice()));
    }

    #[test]
    fn plonk_ffi_credential_rejects_wrong_issuer_and_forged_attribute() {
        let s = session();
        let keys = s.issuer_keygen().unwrap();
        let other = s.issuer_keygen().unwrap();
        let cred = s.issue_credential(claims(), keys.secret_key_bytes).unwrap();
        let proof = s
            .prove_credential(
                claims(), cred.blinding_bytes, cred.signature_bytes,
                keys.public_key_bytes.clone(), vec![0, 4],
            )
            .unwrap();
        let ok_attrs = revealed(&[(0, "given_name: Jan"), (4, "age_over_18: true")]);

        // jiný vydavatel
        let res = s
            .verify_credential(proof.proof_bytes.clone(), other.public_key_bytes, ok_attrs)
            .unwrap();
        assert!(!res.is_valid);
        // podvržený atribut
        let res = s
            .verify_credential(
                proof.proof_bytes,
                keys.public_key_bytes,
                revealed(&[(0, "given_name: Jan"), (4, "age_over_18: false")]),
            )
            .unwrap();
        assert!(!res.is_valid);
    }

    #[test]
    fn plonk_ffi_credential_validates_input() {
        let s = session();
        let keys = s.issuer_keygen().unwrap();
        let cred = s.issue_credential(claims(), keys.secret_key_bytes.clone()).unwrap();

        // špatná délka tajného klíče a podpisu
        assert!(matches!(
            s.issue_credential(claims(), vec![1, 2, 3]),
            Err(CryptoError::SerializationError(_))
        ));
        assert!(matches!(
            s.prove_credential(claims(), cred.blinding_bytes.clone(), vec![0; 10],
                keys.public_key_bytes.clone(), vec![0]),
            Err(CryptoError::SerializationError(_))
        ));
        // neplatný veřejný klíč vydavatele (nesmysl a identita)
        let mut identity = vec![0u8; 32];
        identity[0] = 1;
        for bad in [vec![1, 2, 3], identity] {
            assert!(matches!(
                s.prove_credential(claims(), cred.blinding_bytes.clone(),
                    cred.signature_bytes.clone(), bad.clone(), vec![0]),
                Err(CryptoError::InvalidInput(_))
            ));
            assert!(matches!(
                s.verify_credential(vec![0; 10], bad, vec![]),
                Err(CryptoError::SerializationError(_)) | Err(CryptoError::InvalidInput(_))
            ));
        }
        // index mimo rozsah
        assert!(matches!(
            s.prove_credential(claims(), cred.blinding_bytes.clone(), cred.signature_bytes.clone(),
                keys.public_key_bytes.clone(), vec![99]),
            Err(CryptoError::InvalidInput(_))
        ));
        // SRS 2^12 je pro tento obvod malé a musí to skončit chybou, ne pádem
        let small = PlonkSession::new();
        small.setup_srs(12).unwrap();
        assert!(matches!(small.compile_credential(), Err(CryptoError::PlonkError(_))));
        // volání bez compileCredential
        let fresh = PlonkSession::new();
        assert!(matches!(
            fresh.prove_credential(claims(), cred.blinding_bytes, cred.signature_bytes,
                keys.public_key_bytes, vec![0]),
            Err(CryptoError::InvalidInput(_))
        ));
    }
}
