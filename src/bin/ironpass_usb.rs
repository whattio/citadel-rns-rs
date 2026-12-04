//! `ironpass-usb` — Provision & verify IPK1 (`vault.ironpass`) USB security keys
//! for CITADEL-AUTH-V2 (WHO = Ed25519 Human Key, WHAT = 23 CIRPASS-2 Role VCs).

use anyhow::{anyhow, Result};
use citadel_rns_rs::auth_v2::{
    find_cirpass_role, open_drive_file, seal_drive_file, verify_session_and_vc, CitadelRoleVc,
    EncryptedUsbSigner, HumanSigner, IronPassVaultPayload, CIRPASS_ROLES,
};
use citadel_rns_rs::security::now_unix_secs;
use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "ironpass-usb", about = "Provision & verify IPK1 USB hardware identity vaults")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List all 23 CIRPASS-2 / EUDPP Actor Roles & ESPR Tiers
    ListRoles,
    /// Initialize a cold ROOT issuer vault (`vault.ironpass`)
    InitRoot {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = "ROOT-SE")]
        label: String,
        #[arg(long, default_value = "Sweden")]
        site: String,
        #[arg(long, env = "IRONPASS_ROOT_PASS")]
        passphrase: Option<String>,
    },
    /// Mint a Human/Bot/Tech USB vault signed by the ROOT issuer
    IssueStick {
        #[arg(long)]
        root_vault: PathBuf,
        #[arg(long)]
        out_vault: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        site: String,
        /// Any of the 23 CIRPASS-2 role IDs or 3-letter codes (e.g. manufacturer, MFG, REP, RCY, CUS)
        #[arg(long)]
        role: String,
        /// Allow Tier 2 Physics actuation (relays, CAN, OTA, EPCIS seal)
        #[arg(long, default_value_t = false)]
        physics: bool,
        /// Optional pinned device public keys (repeatable)
        #[arg(long = "allow-device")]
        allow_devices: Vec<String>,
        #[arg(long, default_value_t = 8760)]
        ttl_hours: u64,
        #[arg(long, env = "IRONPASS_ROOT_PASS")]
        root_pass: Option<String>,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        stick_pass: Option<String>,
    },
    /// Unlock a vault in zeroized RAM and print its WHO + WHAT metadata
    Inspect {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
    /// Sign a short-lived HumanSessionCert (wiping root seed) and verify WHO + WHAT offline
    VerifyTest {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        root_pub: String,
        #[arg(long, default_value = "local-workstation")]
        device_pub: String,
        #[arg(long, default_value_t = false)]
        physics: bool,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
    /// Ensure a 32-byte AES-256-GCM drive key is sealed inside vault.ironpass
    DriveInit {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
    /// Encrypt a file into <drive-dir>/<name>.ipf1 on the USB drive
    PutFile {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        drive_dir: Option<PathBuf>,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
    /// Decrypt an .ipf1 file from the USB drive (writes to --out)
    GetFile {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
    /// List encrypted .ipf1 files in the USB drive folder
    ListFiles {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        drive_dir: Option<PathBuf>,
        #[arg(long, env = "IRONPASS_STICK_PASS")]
        passphrase: Option<String>,
    },
}

fn default_drive_dir(vault: &Path, custom: Option<PathBuf>) -> PathBuf {
    custom.unwrap_or_else(|| {
        vault
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("ironpass-drive")
    })
}

fn read_pass(opt: Option<String>, prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = opt {
        return Ok(Zeroizing::new(p));
    }
    print!("{prompt}: ");
    io::stdout().flush()?;
    let is_tty = io::stdin().is_terminal();
    if is_tty {
        let _ = Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);
    if is_tty {
        let _ = Command::new("stty").arg("echo").status();
        println!();
    }
    res?;
    Ok(Zeroizing::new(line.trim_end_matches(&['\r', '\n'][..]).to_string()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::ListRoles => {
            println!("{:<6} {:<26} {:<30} {}", "CODE", "CIRPASS-2 ROLE ID", "ESPR TIER", "LABEL");
            for r in CIRPASS_ROLES {
                println!("{:<6} {:<26} {:<30} {}", r.short_name, r.id, r.espr_tier, r.label);
            }
        }
        Cmd::InitRoot { vault, label, site, passphrase } => {
            let pass = read_pass(passphrase, "Enter passphrase for new ROOT vault")?;
            let mut root = IronPassVaultPayload::generate(&label, &site, true);
            root.trusted_roots.push(root.ed25519_pub_hex.clone());
            let signer = EncryptedUsbSigner { vault_path: vault.clone() };
            signer.write_vault(&root, &pass)?;
            println!("Initialized ROOT IPK1 vault: {}", vault.display());
            println!("  Label:       {}", root.label);
            println!("  Site:        {}", root.site);
            println!("  Root PubKey: {}", root.ed25519_pub_hex);
        }
        Cmd::IssueStick {
            root_vault,
            out_vault,
            label,
            site,
            role,
            physics,
            allow_devices,
            ttl_hours,
            root_pass,
            stick_pass,
        } => {
            let role_def = find_cirpass_role(&role)
                .ok_or_else(|| anyhow!("Unknown CIRPASS-2 role '{role}'. Run `ironpass-usb list-roles`."))?;
            let r_pass = read_pass(root_pass, "Enter ROOT vault passphrase")?;
            let s_pass = read_pass(stick_pass, &format!("Enter new passphrase for stick '{label}'"))?;

            let root_signer = EncryptedUsbSigner { vault_path: root_vault };
            let root_payload = root_signer.read_vault(&r_pass)?;
            let root_sk = root_payload.signing_key()?;
            let root_pub = root_payload.ed25519_pub_hex.clone();

            let mut stick = IronPassVaultPayload::generate(&label, &site, false);
            stick.trusted_roots.push(root_pub.clone());
            let vc = CitadelRoleVc::mint(
                &root_sk,
                &stick.ed25519_pub_hex,
                role_def,
                physics,
                allow_devices,
                ttl_hours.saturating_mul(3600),
            );
            stick.credentials.push(vc);

            let out_signer = EncryptedUsbSigner { vault_path: out_vault.clone() };
            out_signer.write_vault(&stick, &s_pass)?;
            println!("Issued IPK1 stick: {}", out_vault.display());
            println!("  Label:        {}", stick.label);
            println!("  Site:         {}", stick.site);
            println!("  WHO PubKey:   {}", stick.ed25519_pub_hex);
            println!("  WHAT Role:    {} ({}) [{}]", role_def.id, role_def.short_name, role_def.espr_tier);
            println!("  Tier2Physics: {}", physics);
            println!("  Root Issuer:  {}", root_pub);
        }
        Cmd::Inspect { vault, passphrase } => {
            let pass = read_pass(passphrase, "Enter vault passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault };
            let p = signer.read_vault(&pass)?;
            println!("Label:       {}", p.label);
            println!("Site:        {}", p.site);
            println!("Root Issuer: {}", p.is_root_issuer);
            println!("WHO PubKey:  {}", p.ed25519_pub_hex);
            for vc in &p.credentials {
                println!(
                    "  VC {} | role={} | tier={} | physics={} | expires={}",
                    vc.vc_id, vc.cirpass_role_id, vc.espr_tier, vc.tier2_physics_allowed, vc.expires_at
                );
            }
        }
        Cmd::VerifyTest { vault, root_pub, device_pub, physics, passphrase } => {
            let pass = read_pass(passphrase, "Enter stick passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault };
            let (cert, vc_opt) = signer.sign_session_cert(&pass, &device_pub, 3600)?;
            let vc = vc_opt.ok_or_else(|| anyhow!("No role VC attached to this stick"))?;
            verify_session_and_vc(&cert, &vc, &[root_pub], physics, now_unix_secs())?;
            println!(
                "CITADEL-AUTH-V2 VERIFIED: WHO={} | WHAT={} ({}) | device={} | physics={}",
                cert.human_pub, cert.role_id, cert.espr_tier, cert.device_pub, physics
            );
        }
        Cmd::DriveInit { vault, passphrase } => {
            let pass = read_pass(passphrase, "Enter vault passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault.clone() };
            let mut p = signer.read_vault(&pass)?;
            if p.ensure_drive_key() {
                signer.write_vault(&p, &pass)?;
                println!("Sealed new 256-bit AES-GCM drive key into {}", vault.display());
            } else {
                println!("Drive key already present in {}", vault.display());
            }
        }
        Cmd::PutFile { vault, input, drive_dir, passphrase } => {
            let pass = read_pass(passphrase, "Enter vault passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault.clone() };
            let mut p = signer.read_vault(&pass)?;
            if p.ensure_drive_key() {
                signer.write_vault(&p, &pass)?;
            }
            let dk = p.drive_key_bytes()?;
            let data = Zeroizing::new(fs::read(&input)?);
            let fname = input
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow!("Invalid input filename"))?;
            let sealed = seal_drive_file(&dk, fname, &data)?;
            let dir = default_drive_dir(&vault, drive_dir);
            fs::create_dir_all(&dir)?;
            let out_path = dir.join(format!("{fname}.ipf1"));
            fs::write(&out_path, sealed)?;
            println!("Encrypted {} ({} B) -> {}", fname, data.len(), out_path.display());
        }
        Cmd::GetFile { vault, input, out, passphrase } => {
            let pass = read_pass(passphrase, "Enter vault passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault };
            let p = signer.read_vault(&pass)?;
            let dk = p.drive_key_bytes()?;
            let blob = fs::read(&input)?;
            let env = open_drive_file(&dk, &blob)?;
            let out_path = out.unwrap_or_else(|| PathBuf::from(&env.filename));
            fs::write(&out_path, &env.data)?;
            println!(
                "Decrypted {} ({} B, sha256={}) -> {}",
                env.filename, env.size_bytes, env.sha256_hex, out_path.display()
            );
        }
        Cmd::ListFiles { vault, drive_dir, passphrase } => {
            let pass = read_pass(passphrase, "Enter vault passphrase")?;
            let signer = EncryptedUsbSigner { vault_path: vault.clone() };
            let p = signer.read_vault(&pass)?;
            let dk = p.drive_key_bytes()?;
            let dir = default_drive_dir(&vault, drive_dir);
            if !dir.exists() {
                println!("No encrypted drive folder yet at {}", dir.display());
                return Ok(());
            }
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("ipf1") {
                    let blob = fs::read(&path)?;
                    match open_drive_file(&dk, &blob) {
                        Ok(env) => println!(
                            "{:<32} {:>9} B  sha256:{}  ({})",
                            env.filename,
                            env.size_bytes,
                            &env.sha256_hex[..16],
                            path.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        Err(_) => println!("{} (different drive key or corrupted)", path.display()),
                    }
                }
            }
        }
    }
    Ok(())
}
