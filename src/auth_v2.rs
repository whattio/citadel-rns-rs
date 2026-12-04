//! CITADEL-AUTH-V2 + IPK1 (`vault.ironpass`) — Clean-Room MIT Rust
//!
//! Separates the three cryptographic identity classes:
//! 1. **Device / Node Key (`device_pub`)**: Proves WHICH hardware (`client_ed25519.key` / NVS).
//! 2. **Human Key (`human_pub`)**: Proves **WHO** you are (stored inside Argon2id + AES-256-GCM
//!    `IPK1` `vault.ironpass` on USB, zeroized from RAM immediately after signing a short-lived
//!    `HumanSessionCert`).
//! 3. **W3C-aligned Role Verifiable Credential (`CitadelRoleVc`)**: Proves **WHAT** CIRPASS-2 /
//!    EUDPP role & ESPR Access Tier you hold, plus whether Tier 2 Physics actuation is permitted.

use crate::security::{hex_decode, hex_encode, now_unix_secs};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::Argon2;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const IPK1_MAGIC: &[u8; 4] = b"IPK1";
pub const IPK1_VERSION: u8 = 1;
pub const IPK1_HEADER_LEN: usize = 4 + 1 + 16 + 12; // magic + ver + salt + nonce

pub const IPF1_MAGIC: &[u8; 4] = b"IPF1";
pub const IPF1_VERSION: u8 = 1;
pub const IPF1_HEADER_LEN: usize = 4 + 1 + 12; // magic + ver + nonce

#[derive(Debug, Clone, Copy)]
pub struct CirpassActorDef {
    pub id: &'static str,
    pub short_name: &'static str,
    pub label: &'static str,
    pub espr_tier: &'static str,
    pub uri: &'static str,
}

/// Canonical CIRPASS-2 / EUDPP Actor Roles (aligned with `ironpass-forge/src/core/ontologies/actors.ts`).
pub const CIRPASS_ROLES: &[CirpassActorDef] = &[
    CirpassActorDef { id: "consumer", short_name: "CON", label: "Consumer", espr_tier: "tier-1-public-consumer", uri: "http://dpp.taltech.ee/EUDPP#ConsumerRole" },
    CirpassActorDef { id: "endUser", short_name: "EDU", label: "End User", espr_tier: "tier-1-public-consumer", uri: "http://dpp.taltech.ee/EUDPP#EndUserRole" },
    CirpassActorDef { id: "professionalRepairer", short_name: "REP", label: "Professional Repairer", espr_tier: "tier-2-professional-operator", uri: "http://dpp.taltech.ee/EUDPP#ProfessionalRepairerRole" },
    CirpassActorDef { id: "refurbisher", short_name: "REF", label: "Refurbisher", espr_tier: "tier-2-professional-operator", uri: "http://dpp.taltech.ee/EUDPP#RefurbisherRole" },
    CirpassActorDef { id: "independentOperator", short_name: "IOP", label: "Independent Operator", espr_tier: "tier-2-professional-operator", uri: "http://dpp.taltech.ee/EUDPP#IndependentOperatorRole" },
    CirpassActorDef { id: "recycler", short_name: "RCY", label: "Recycler", espr_tier: "tier-3-end-of-life", uri: "http://dpp.taltech.ee/EUDPP#RecyclerRole" },
    CirpassActorDef { id: "remanufacturer", short_name: "RMF", label: "Remanufacturer", espr_tier: "tier-3-end-of-life", uri: "http://dpp.taltech.ee/EUDPP#RemanufacturerRole" },
    CirpassActorDef { id: "wasteOperator", short_name: "WOP", label: "Waste Operator", espr_tier: "tier-3-end-of-life", uri: "http://dpp.taltech.ee/EUDPP#WasteOperatorRole" },
    CirpassActorDef { id: "manufacturer", short_name: "MFG", label: "Manufacturer", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#ManufacturerRole" },
    CirpassActorDef { id: "factorySupplier", short_name: "FAC", label: "Factory / Supplier", espr_tier: "tier-4-supply-network", uri: "http://whatt.io/ontology#FactorySupplierRole" },
    CirpassActorDef { id: "importer", short_name: "IMP", label: "Importer", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#ImporterRole" },
    CirpassActorDef { id: "distributor", short_name: "DST", label: "Distributor", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#DistributorRole" },
    CirpassActorDef { id: "authorisedRepresentative", short_name: "ARE", label: "Authorised Representative", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#AuthorisedRepresentativeRole" },
    CirpassActorDef { id: "credentialAgency", short_name: "CRA", label: "Credential Agency", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#CredentialAgencyRole" },
    CirpassActorDef { id: "dealer", short_name: "DLR", label: "Dealer", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#DealerRole" },
    CirpassActorDef { id: "dppServiceProvider", short_name: "DSP", label: "DPP Service Provider", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#DPPServiceProviderRole" },
    CirpassActorDef { id: "economicOperator", short_name: "EOP", label: "Economic Operator", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#EconomicOperatorRole" },
    CirpassActorDef { id: "fulfilmentServiceProvider", short_name: "FSP", label: "Fulfilment Service Provider", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#FulfilmentServiceProviderRole" },
    CirpassActorDef { id: "issuingAgency", short_name: "ISA", label: "Issuing Agency", espr_tier: "tier-4-supply-network", uri: "http://dpp.taltech.ee/EUDPP#IssuingAgencyRole" },
    CirpassActorDef { id: "regulator", short_name: "MSA", label: "Market Surveillance Authority", espr_tier: "tier-5-regulatory", uri: "http://dpp.taltech.ee/EUDPP#MarketSurveillanceAuthorityRole" },
    CirpassActorDef { id: "customsAuthority", short_name: "CUS", label: "Customs Authority", espr_tier: "tier-5-regulatory", uri: "http://dpp.taltech.ee/EUDPP#CustomsAuthorityRole" },
    CirpassActorDef { id: "authority", short_name: "AUT", label: "Authority", espr_tier: "tier-5-regulatory", uri: "http://dpp.taltech.ee/EUDPP#AuthorityRole" },
    CirpassActorDef { id: "conformityAssessmentBody", short_name: "CAB", label: "Conformity Assessment Body", espr_tier: "tier-5-regulatory", uri: "http://dpp.taltech.ee/EUDPP#ConformityAssessmentBodyRole" },
];

pub fn find_cirpass_role(query: &str) -> Option<&'static CirpassActorDef> {
    let q = query.trim();
    CIRPASS_ROLES
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(q) || r.short_name.eq_ignore_ascii_case(q))
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CitadelRoleVc {
    pub vc_id: String,
    pub issuer_pub: String,
    pub subject_pub: String,
    pub cirpass_role_id: String,
    pub espr_tier: String,
    pub tier2_physics_allowed: bool,
    pub allowed_devices: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub vc_sig: String,
}

impl CitadelRoleVc {
    fn canonical_payload(&self) -> String {
        format!(
            "CITADEL-VC-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.issuer_pub.to_ascii_lowercase(),
            self.subject_pub.to_ascii_lowercase(),
            self.cirpass_role_id,
            self.espr_tier,
            self.tier2_physics_allowed,
            self.allowed_devices.join(",").to_ascii_lowercase(),
            self.issued_at,
            self.expires_at
        )
    }

    pub fn mint(
        issuer: &SigningKey,
        subject_pub_hex: &str,
        role: &CirpassActorDef,
        tier2_physics_allowed: bool,
        allowed_devices: Vec<String>,
        ttl_secs: u64,
    ) -> Self {
        let now = now_unix_secs();
        let mut vc = Self {
            vc_id: format!("urn:ironpass:vc:{}:{}", role.short_name.to_ascii_lowercase(), now),
            issuer_pub: hex_encode(issuer.verifying_key().as_bytes()),
            subject_pub: subject_pub_hex.to_ascii_lowercase(),
            cirpass_role_id: role.id.to_string(),
            espr_tier: role.espr_tier.to_string(),
            tier2_physics_allowed,
            allowed_devices,
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
            vc_sig: String::new(),
        };
        let sig = issuer.sign(vc.canonical_payload().as_bytes());
        vc.vc_sig = hex_encode(&sig.to_bytes());
        vc
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanSessionCert {
    pub human_pub: String,
    pub device_pub: String,
    pub role_id: String,
    pub espr_tier: String,
    pub tier2_physics: bool,
    pub issued_at: u64,
    pub expires_at: u64,
    pub human_sig: String,
}

impl HumanSessionCert {
    fn canonical_payload(&self) -> String {
        format!(
            "CITADEL-HUMAN-CERT-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.human_pub.to_ascii_lowercase(),
            self.device_pub.to_ascii_lowercase(),
            self.role_id,
            self.espr_tier,
            self.tier2_physics,
            self.issued_at,
            self.expires_at
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IronPassVaultPayload {
    pub label: String,
    pub site: String,
    pub is_root_issuer: bool,
    pub ed25519_seed_hex: String,
    pub ed25519_pub_hex: String,
    pub trusted_roots: Vec<String>,
    pub credentials: Vec<CitadelRoleVc>,
    pub ifac_key_hex: Option<String>,
    #[serde(default)]
    pub drive_key_hex: Option<String>,
}

impl IronPassVaultPayload {
    pub fn generate(label: &str, site: &str, is_root_issuer: bool) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        let sk = SigningKey::from_bytes(&seed);
        let pub_hex = hex_encode(sk.verifying_key().as_bytes());
        let seed_hex = hex_encode(&*seed);
        Self {
            label: label.to_string(),
            site: site.to_string(),
            is_root_issuer,
            ed25519_seed_hex: seed_hex,
            ed25519_pub_hex: pub_hex,
            trusted_roots: Vec::new(),
            credentials: Vec::new(),
            ifac_key_hex: None,
            drive_key_hex: Some(Self::generate_drive_key_hex()),
        }
    }

    pub fn generate_drive_key_hex() -> String {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *raw);
        hex_encode(&*raw)
    }

    pub fn ensure_drive_key(&mut self) -> bool {
        if self.drive_key_hex.as_deref().unwrap_or("").is_empty() {
            self.drive_key_hex = Some(Self::generate_drive_key_hex());
            true
        } else {
            false
        }
    }

    pub fn drive_key_bytes(&self) -> Result<Zeroizing<[u8; 32]>> {
        let hex_str = self
            .drive_key_hex
            .as_deref()
            .ok_or_else(|| anyhow!("No drive_key_hex in vault; run `drive-init` first"))?;
        let raw = Zeroizing::new(hex_decode(hex_str)?);
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Expected 32-byte drive_key_hex"))?;
        Ok(Zeroizing::new(arr))
    }

    pub fn signing_key(&self) -> Result<SigningKey> {
        let raw = Zeroizing::new(hex_decode(&self.ed25519_seed_hex)?);
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Expected 32-byte Ed25519 seed in vault"))?;
        Ok(SigningKey::from_bytes(&arr))
    }
}

fn derive_ipk1_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

pub fn seal_ipk1(payload: &IronPassVaultPayload, passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.len() < 6 {
        bail!("Passphrase must be at least 6 characters");
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_ipk1_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).context("AES-256-GCM init")?;
    let json = Zeroizing::new(serde_json::to_vec(payload)?);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), json.as_slice())
        .map_err(|e| anyhow!("IPK1 encrypt failed: {e}"))?;

    let mut out = Vec::with_capacity(IPK1_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(IPK1_MAGIC);
    out.push(IPK1_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_ipk1(blob: &[u8], passphrase: &str) -> Result<IronPassVaultPayload> {
    if blob.len() < IPK1_HEADER_LEN + 16 || &blob[0..4] != IPK1_MAGIC {
        bail!("Not a valid IPK1 vault.ironpass file");
    }
    if blob[4] != IPK1_VERSION {
        bail!("Unsupported IPK1 version {}", blob[4]);
    }
    let salt: [u8; 16] = blob[5..21].try_into().unwrap();
    let nonce_bytes: [u8; 12] = blob[21..33].try_into().unwrap();
    let ciphertext = &blob[33..];

    let key = derive_ipk1_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).context("AES-256-GCM init")?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| anyhow!("Wrong passphrase or corrupted IPK1 vault"))?,
    );
    let payload: IronPassVaultPayload = serde_json::from_slice(&plaintext)?;
    Ok(payload)
}

pub trait HumanSigner {
    fn sign_session_cert(
        &self,
        passphrase: &str,
        device_pub_hex: &str,
        ttl_secs: u64,
    ) -> Result<(HumanSessionCert, Option<CitadelRoleVc>)>;
}

pub struct EncryptedUsbSigner {
    pub vault_path: std::path::PathBuf,
}

impl EncryptedUsbSigner {
    pub fn write_vault(&self, payload: &IronPassVaultPayload, passphrase: &str) -> Result<()> {
        let sealed = seal_ipk1(payload, passphrase)?;
        if let Some(parent) = self.vault_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.vault_path, sealed)?;
        Ok(())
    }

    pub fn read_vault(&self, passphrase: &str) -> Result<IronPassVaultPayload> {
        let blob = fs::read(&self.vault_path)
            .with_context(|| format!("Reading {}", self.vault_path.display()))?;
        open_ipk1(&blob, passphrase)
    }
}

impl HumanSigner for EncryptedUsbSigner {
    fn sign_session_cert(
        &self,
        passphrase: &str,
        device_pub_hex: &str,
        ttl_secs: u64,
    ) -> Result<(HumanSessionCert, Option<CitadelRoleVc>)> {
        // Decrypt in Zeroizing RAM, sign short-lived HumanSessionCert, immediately drop root seed.
        let payload = self.read_vault(passphrase)?;
        let sk = payload.signing_key()?;
        let vc = payload.credentials.first().cloned();
        let (role_id, espr_tier, tier2_physics) = match &vc {
            Some(c) => (
                c.cirpass_role_id.clone(),
                c.espr_tier.clone(),
                c.tier2_physics_allowed,
            ),
            None => (
                if payload.is_root_issuer {
                    "issuingAgency".to_string()
                } else {
                    "endUser".to_string()
                },
                "tier-1-public-consumer".to_string(),
                false,
            ),
        };
        let now = now_unix_secs();
        let mut cert = HumanSessionCert {
            human_pub: payload.ed25519_pub_hex.clone(),
            device_pub: device_pub_hex.to_ascii_lowercase(),
            role_id,
            espr_tier,
            tier2_physics,
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
            human_sig: String::new(),
        };
        let sig = sk.sign(cert.canonical_payload().as_bytes());
        cert.human_sig = hex_encode(&sig.to_bytes());
        // `payload` and `sk` drop & zeroize here.
        Ok((cert, vc))
    }
}

fn verify_ed25519_strict(pub_hex: &str, msg: &[u8], sig_hex: &str) -> Result<()> {
    let pub_bytes: [u8; 32] = hex_decode(pub_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid Ed25519 public key length"))?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid Ed25519 signature length"))?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(msg, &sig)
        .map_err(|_| anyhow!("Ed25519 verify_strict failed"))
}

pub fn verify_session_and_vc(
    cert: &HumanSessionCert,
    vc: &CitadelRoleVc,
    trusted_roots: &[String],
    require_tier2_physics: bool,
    now_secs: u64,
) -> Result<()> {
    if now_secs > cert.expires_at {
        bail!("HumanSessionCert expired");
    }
    if now_secs > vc.expires_at {
        bail!("CitadelRoleVc expired");
    }
    if !trusted_roots
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&vc.issuer_pub))
    {
        bail!("Untrusted VC issuer root {}", vc.issuer_pub);
    }
    if !cert.human_pub.eq_ignore_ascii_case(&vc.subject_pub) {
        bail!("HumanSessionCert subject does not match VC subject");
    }
    if !vc.allowed_devices.is_empty()
        && !vc
            .allowed_devices
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&cert.device_pub))
    {
        bail!("Device {} is not in VC allowed_devices", cert.device_pub);
    }
    if require_tier2_physics && !vc.tier2_physics_allowed {
        bail!(
            "Role {} is denied Tier 2 Physics actuation",
            vc.cirpass_role_id
        );
    }
    verify_ed25519_strict(
        &cert.human_pub,
        cert.canonical_payload().as_bytes(),
        &cert.human_sig,
    )?;
    verify_ed25519_strict(
        &vc.issuer_pub,
        vc.canonical_payload().as_bytes(),
        &vc.vc_sig,
    )?;
    Ok(())
}

pub fn find_mounted_usb_vault(mount_root: &Path) -> Option<std::path::PathBuf> {
    let direct = mount_root.join("vault.ironpass");
    if direct.exists() {
        return Some(direct);
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DriveFileEnvelope {
    pub filename: String,
    #[serde(default = "default_drive_folder")]
    pub folder: String,
    pub sha256_hex: String,
    pub size_bytes: usize,
    pub created_at: u64,
    pub data: Vec<u8>,
}

fn default_drive_folder() -> String {
    "General".to_string()
}

/// Encrypts a file into `IPF1` (`AES-256-GCM`) using the vault's 32-byte `drive_key`.
pub fn seal_drive_file(drive_key: &[u8; 32], filename: &str, data: &[u8]) -> Result<Vec<u8>> {
    seal_drive_file_in_folder(drive_key, "General", filename, data)
}

/// Encrypts a file with an encrypted virtual folder path into `IPF1` (`AES-256-GCM`).
pub fn seal_drive_file_in_folder(
    drive_key: &[u8; 32],
    folder: &str,
    filename: &str,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let clean_folder = folder.trim().trim_matches('/');
    let folder_val = if clean_folder.is_empty() {
        "General".to_string()
    } else {
        clean_folder.to_string()
    };
    let sha = hex_encode(&Sha256::digest(data));
    let env = DriveFileEnvelope {
        filename: filename.to_string(),
        folder: folder_val,
        sha256_hex: sha,
        size_bytes: data.len(),
        created_at: now_unix_secs(),
        data: data.to_vec(),
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&env)?);
    let cipher = Aes256Gcm::new_from_slice(drive_key).context("AES-256-GCM init")?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|e| anyhow!("IPF1 encrypt failed: {e}"))?;

    let mut out = Vec::with_capacity(IPF1_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(IPF1_MAGIC);
    out.push(IPF1_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an `IPF1` file in zeroized RAM and verifies its SHA-256 integrity.
pub fn open_drive_file(drive_key: &[u8; 32], blob: &[u8]) -> Result<DriveFileEnvelope> {
    if blob.len() < IPF1_HEADER_LEN + 16 || &blob[0..4] != IPF1_MAGIC {
        bail!("Not a valid IPF1 encrypted drive file");
    }
    if blob[4] != IPF1_VERSION {
        bail!("Unsupported IPF1 version {}", blob[4]);
    }
    let nonce_bytes: [u8; 12] = blob[5..17].try_into().unwrap();
    let ciphertext = &blob[17..];

    let cipher = Aes256Gcm::new_from_slice(drive_key).context("AES-256-GCM init")?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| anyhow!("Wrong drive key or corrupted IPF1 file"))?,
    );
    let env: DriveFileEnvelope = serde_json::from_slice(&plaintext)?;
    let actual_sha = hex_encode(&Sha256::digest(&env.data));
    if actual_sha != env.sha256_hex {
        bail!("IPF1 SHA-256 mismatch");
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipk1_roundtrip_and_4_stick_matrix() {
        let root_payload = IronPassVaultPayload::generate("ROOT-SE", "Sweden", true);
        let root_sk = root_payload.signing_key().unwrap();
        let trusted_roots = vec![root_payload.ed25519_pub_hex.clone()];

        // Seal & reopen ROOT with Argon2id + AES-256-GCM
        let sealed = seal_ipk1(&root_payload, "test-pass-123").unwrap();
        assert_eq!(&sealed[0..4], IPK1_MAGIC);
        assert!(open_ipk1(&sealed, "wrong-pass").is_err());
        let reopened = open_ipk1(&sealed, "test-pass-123").unwrap();
        assert_eq!(reopened.ed25519_pub_hex, root_payload.ed25519_pub_hex);

        // Stick 2: STEFAN (manufacturer, Tier 2 Physics allowed)
        let mut stefan = IronPassVaultPayload::generate("STEFAN-DXB", "Dubai", false);
        let mfg = find_cirpass_role("manufacturer").unwrap();
        stefan.credentials.push(CitadelRoleVc::mint(
            &root_sk,
            &stefan.ed25519_pub_hex,
            mfg,
            true,
            vec![],
            86400 * 365,
        ));

        // Stick 3: TECH-48H (professionalRepairer, pinned to 1 device, NO Physics)
        let mut tech = IronPassVaultPayload::generate("TECH-48H", "Dubai", false);
        let rep = find_cirpass_role("professionalRepairer").unwrap();
        tech.credentials.push(CitadelRoleVc::mint(
            &root_sk,
            &tech.ed25519_pub_hex,
            rep,
            false,
            vec!["dev_pinned_01".to_string()],
            48 * 3600,
        ));

        let tmp = std::env::temp_dir().join("ipk1_test_vault.ironpass");
        let signer = EncryptedUsbSigner { vault_path: tmp.clone() };
        signer.write_vault(&tech, "tech-pass-99").unwrap();
        let (cert_ok, vc_opt) = signer
            .sign_session_cert("tech-pass-99", "dev_pinned_01", 3600)
            .unwrap();
        let vc = vc_opt.unwrap();
        let now = now_unix_secs();

        // Tier 1 Read passes on pinned device; Tier 2 Physics fails; wrong device fails.
        assert!(verify_session_and_vc(&cert_ok, &vc, &trusted_roots, false, now).is_ok());
        assert!(verify_session_and_vc(&cert_ok, &vc, &trusted_roots, true, now).is_err());

        let (cert_wrong_dev, _) = signer
            .sign_session_cert("tech-pass-99", "other_dev_99", 3600)
            .unwrap();
        assert!(verify_session_and_vc(&cert_wrong_dev, &vc, &trusted_roots, false, now).is_err());

        // STEFAN passes Tier 2 Physics
        signer.write_vault(&stefan, "stefan-pass-99").unwrap();
        let (scert, svc) = signer
            .sign_session_cert("stefan-pass-99", "any_device", 3600)
            .unwrap();
        assert!(verify_session_and_vc(&scert, &svc.unwrap(), &trusted_roots, true, now).is_ok());

        // IPF1 encrypted drive file roundtrip + wrong-key rejection
        let dk = stefan.drive_key_bytes().unwrap();
        let sample = b"{\"asset\":\"Porsche 964 RSR-e\",\"voltage\":800}";
        let enc = seal_drive_file(&dk, "964-telemetry.json", sample).unwrap();
        assert_eq!(&enc[0..4], IPF1_MAGIC);
        let dec = open_drive_file(&dk, &enc).unwrap();
        assert_eq!(dec.filename, "964-telemetry.json");
        assert_eq!(dec.data, sample);
        let wrong_dk = [0xAAu8; 32];
        assert!(open_drive_file(&wrong_dk, &enc).is_err());

        let _ = fs::remove_file(tmp);
    }
}
