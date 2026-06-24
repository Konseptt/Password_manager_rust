use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use csv::ReaderBuilder;
use rand::{rngs::OsRng, seq::SliceRandom, Rng, RngCore};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, path::Path};
use zeroize::Zeroize;

const SALT_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 24;

/// Known plaintext encrypted under the master key so we can verify the master
/// password at unlock time instead of silently accepting a wrong one.
const VERIFIER_PLAINTEXT: &[u8] = b"secure_password_manager::verifier::v1";

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";

#[derive(Serialize, Deserialize, Clone)]
struct PasswordEntry {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Stored credential. Serialized to JSON before encryption so that a `:` (or
/// any other byte) inside a username or password round-trips losslessly.
#[derive(Serialize, Deserialize)]
struct Credential {
    username: String,
    password: String,
}

#[derive(Serialize, Deserialize)]
struct PasswordFile {
    salt: Vec<u8>,
    /// Present once the vault has been initialized; used to validate the master
    /// password. `serde(default)` keeps older vault files (without this field)
    /// loadable.
    #[serde(default)]
    verifier: Option<PasswordEntry>,
    passwords: HashMap<String, PasswordEntry>,
}

impl Default for PasswordFile {
    fn default() -> Self {
        let mut salt = vec![0u8; SALT_LENGTH];
        OsRng.fill_bytes(&mut salt);
        Self {
            salt,
            verifier: None,
            passwords: HashMap::new(),
        }
    }
}

/// Options controlling random password generation.
pub struct GenOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            length: 16,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

pub struct PasswordManager {
    file_path: String,
    cipher: Option<XChaCha20Poly1305>,
    password_file: PasswordFile,
}

impl PasswordManager {
    pub fn new(file_path: &str) -> Self {
        let password_file = if Path::new(file_path).exists() {
            match fs::read_to_string(file_path) {
                Ok(content) => match serde_json::from_str(&content) {
                    Ok(pf) => pf,
                    Err(e) => {
                        eprintln!("Error parsing password file {}: {}", file_path, e);
                        PasswordFile::default()
                    }
                },
                Err(e) => {
                    eprintln!("Error reading password file {}: {}", file_path, e);
                    PasswordFile::default()
                }
            }
        } else {
            PasswordFile::default()
        };

        Self {
            file_path: file_path.to_string(),
            cipher: None,
            password_file,
        }
    }

    /// `true` when no vault has been created yet (no entries and no verifier).
    /// The GUI uses this to decide between a "create master password" and an
    /// "unlock" prompt.
    pub fn is_new_vault(&self) -> bool {
        self.password_file.verifier.is_none() && self.password_file.passwords.is_empty()
    }

    /// Unlock the vault. Validates the master password against the stored
    /// verifier (or, for legacy vaults without one, against an existing entry).
    /// Returns an error on a wrong master password instead of silently
    /// "succeeding" and failing later at decryption time.
    pub fn initialize(&mut self, master_password: &str) -> Result<()> {
        if master_password.is_empty() {
            return Err(anyhow!("Master password cannot be empty"));
        }

        let cipher = derive_cipher(master_password, &self.password_file.salt)?;

        match &self.password_file.verifier {
            Some(verifier) => {
                let pt = decrypt_blob(&cipher, verifier)
                    .map_err(|_| anyhow!("Invalid master password"))?;
                if pt.as_slice() != VERIFIER_PLAINTEXT {
                    return Err(anyhow!("Invalid master password"));
                }
                self.cipher = Some(cipher);
            }
            None => {
                // No verifier yet. If the vault already has entries (legacy
                // format), validate the master password against one of them
                // before adopting it, so a typo cannot lock out a real vault.
                if let Some(entry) = self.password_file.passwords.values().next() {
                    decrypt_blob(&cipher, entry)
                        .map_err(|_| anyhow!("Invalid master password"))?;
                }
                let verifier = encrypt_blob(&cipher, VERIFIER_PLAINTEXT)?;
                self.password_file.verifier = Some(verifier);
                self.cipher = Some(cipher);
                // Persist salt + verifier so the vault is stable on disk.
                self.save_to_file()?;
            }
        }

        Ok(())
    }

    /// Lock the vault, dropping the in-memory cipher.
    pub fn lock(&mut self) {
        self.cipher = None;
    }

    fn put(&mut self, website: &str, username: &str, password: &str) -> Result<()> {
        let cipher = self.cipher.as_ref().ok_or_else(|| anyhow!("Not initialized"))?;
        let cred = Credential {
            username: username.to_string(),
            password: password.to_string(),
        };
        let plaintext = serde_json::to_vec(&cred)?;
        let entry = encrypt_blob(cipher, &plaintext)?;
        self.password_file
            .passwords
            .insert(website.to_string(), entry);
        Ok(())
    }

    pub fn store_password(&mut self, website: &str, username: &str, password: &str) -> Result<()> {
        self.put(website, username, password)?;
        self.save_to_file()?;
        Ok(())
    }

    pub fn get_password(&self, website: &str) -> Result<(String, String)> {
        let cipher = self.cipher.as_ref().ok_or_else(|| anyhow!("Not initialized"))?;
        let entry = self
            .password_file
            .passwords
            .get(website)
            .ok_or_else(|| anyhow!("Website not found"))?;

        let plaintext = decrypt_blob(cipher, entry)?;
        parse_credential(plaintext)
    }

    pub fn delete_password(&mut self, website: &str) -> Result<()> {
        if self.cipher.is_none() {
            return Err(anyhow!("Not initialized"));
        }
        if self.password_file.passwords.remove(website).is_none() {
            return Err(anyhow!("Website not found"));
        }
        self.save_to_file()?;
        Ok(())
    }

    /// Re-encrypt the whole vault under a new master password (fresh salt).
    pub fn change_master_password(&mut self, new_master: &str) -> Result<()> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| anyhow!("Not initialized"))?;
        if new_master.is_empty() {
            return Err(anyhow!("Master password cannot be empty"));
        }

        // Decrypt every entry with the current key first.
        let mut decrypted: Vec<(String, Vec<u8>)> = Vec::new();
        for (site, entry) in &self.password_file.passwords {
            decrypted.push((site.clone(), decrypt_blob(cipher, entry)?));
        }

        // Derive a new key from a new salt and re-encrypt everything.
        let mut new_salt = vec![0u8; SALT_LENGTH];
        OsRng.fill_bytes(&mut new_salt);
        let new_cipher = derive_cipher(new_master, &new_salt)?;

        let mut new_map = HashMap::new();
        for (site, plaintext) in decrypted {
            new_map.insert(site, encrypt_blob(&new_cipher, &plaintext)?);
        }
        let verifier = encrypt_blob(&new_cipher, VERIFIER_PLAINTEXT)?;

        self.password_file.salt = new_salt;
        self.password_file.verifier = Some(verifier);
        self.password_file.passwords = new_map;
        self.cipher = Some(new_cipher);
        self.save_to_file()?;
        Ok(())
    }

    /// Sorted list of stored websites.
    pub fn list_websites(&self) -> Vec<String> {
        let mut v: Vec<String> = self.password_file.passwords.keys().cloned().collect();
        v.sort();
        v
    }

    #[allow(dead_code)] // public API; exercised by tests
    pub fn entry_count(&self) -> usize {
        self.password_file.passwords.len()
    }

    /// Legacy generator kept for compatibility: full charset, fixed.
    #[allow(dead_code)] // superseded by `generate_password_with`; kept for the public API and tests
    pub fn generate_password(&self, length: usize) -> String {
        const CHARSET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()";
        let mut rng = rand::thread_rng();
        (0..length)
            .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
            .collect()
    }

    /// Configurable generator. Guarantees at least one character from each
    /// selected class (when the length allows) and shuffles the result.
    pub fn generate_password_with(&self, opts: &GenOptions) -> Result<String> {
        if opts.length == 0 {
            return Err(anyhow!("Length must be at least 1"));
        }

        let mut classes: Vec<&[u8]> = Vec::new();
        if opts.lowercase {
            classes.push(LOWER);
        }
        if opts.uppercase {
            classes.push(UPPER);
        }
        if opts.digits {
            classes.push(DIGITS);
        }
        if opts.symbols {
            classes.push(SYMBOLS);
        }
        if classes.is_empty() {
            return Err(anyhow!("Select at least one character set"));
        }

        let pool: Vec<u8> = classes.concat();
        let mut rng = rand::thread_rng();
        let mut out: Vec<u8> = Vec::with_capacity(opts.length);

        for class in &classes {
            if out.len() < opts.length {
                out.push(class[rng.gen_range(0..class.len())]);
            }
        }
        while out.len() < opts.length {
            out.push(pool[rng.gen_range(0..pool.len())]);
        }
        out.shuffle(&mut rng);

        // All bytes come from ASCII charsets, so this is always valid UTF-8.
        Ok(String::from_utf8(out).expect("charset is ASCII"))
    }

    /// Import credentials from a CSV file. Columns are matched by header name
    /// (url/username/password and common aliases), falling back to indexes
    /// 1/2/3 for headerless exports. Returns the number of entries imported.
    pub fn import_from_csv(&mut self, csv_path: &str) -> Result<usize> {
        if self.cipher.is_none() {
            return Err(anyhow!("Not initialized"));
        }

        let mut rdr = ReaderBuilder::new()
            .has_headers(true)
            .flexible(true)
            .from_path(csv_path)
            .map_err(|e| anyhow!("Failed to open CSV file: {}", e))?;

        let headers = rdr
            .headers()
            .map_err(|e| anyhow!("Failed to read CSV header: {}", e))?
            .clone();
        let find = |names: &[&str]| -> Option<usize> {
            headers.iter().position(|h| {
                let h = h.trim().to_lowercase();
                names.iter().any(|n| h == *n)
            })
        };
        let url_idx = find(&["url", "website", "site", "login_uri", "uri"]).unwrap_or(1);
        let user_idx =
            find(&["username", "user", "login", "login_username", "email"]).unwrap_or(2);
        let pass_idx = find(&["password", "pass", "login_password"]).unwrap_or(3);

        let mut count = 0usize;
        for result in rdr.records() {
            let record = result.map_err(|e| anyhow!("Error reading CSV record: {}", e))?;
            let website = record.get(url_idx).ok_or_else(|| {
                anyhow!(
                    "Missing URL column (index {}) in CSV record: {:?}",
                    url_idx,
                    record.iter().collect::<Vec<&str>>()
                )
            })?;
            let username = record.get(user_idx).ok_or_else(|| {
                anyhow!(
                    "Missing Username column (index {}) in CSV record: {:?}",
                    user_idx,
                    record.iter().collect::<Vec<&str>>()
                )
            })?;
            let password = record.get(pass_idx).ok_or_else(|| {
                anyhow!(
                    "Missing Password column (index {}) in CSV record: {:?}",
                    pass_idx,
                    record.iter().collect::<Vec<&str>>()
                )
            })?;

            if website.trim().is_empty() {
                continue;
            }
            self.put(website, username, password)?;
            count += 1;
        }

        self.save_to_file()?;
        Ok(count)
    }

    /// Export the decrypted vault to a CSV file (name,url,username,password).
    /// Returns the number of entries written.
    pub fn export_to_csv(&self, path: &str) -> Result<usize> {
        let cipher = self.cipher.as_ref().ok_or_else(|| anyhow!("Not initialized"))?;

        let mut wtr = csv::Writer::from_path(path)
            .map_err(|e| anyhow!("Failed to create CSV file: {}", e))?;
        wtr.write_record(["name", "url", "username", "password"])?;

        let mut sites: Vec<&String> = self.password_file.passwords.keys().collect();
        sites.sort();

        let mut count = 0usize;
        for site in sites {
            let entry = &self.password_file.passwords[site];
            let plaintext = decrypt_blob(cipher, entry)?;
            let (username, password) = parse_credential(plaintext)?;
            wtr.write_record([site.as_str(), site.as_str(), username.as_str(), password.as_str()])?;
            count += 1;
        }
        wtr.flush()?;
        Ok(count)
    }

    fn save_to_file(&self) -> Result<()> {
        let content = serde_json::to_string_pretty(&self.password_file)?;
        // Write to a temp file, tighten permissions, then atomically rename so a
        // crash mid-write cannot corrupt the vault.
        let tmp_path = format!("{}.tmp", self.file_path);
        fs::write(&tmp_path, content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, &self.file_path)?;
        Ok(())
    }
}

fn derive_cipher(master_password: &str, salt: &[u8]) -> Result<XChaCha20Poly1305> {
    let argon2 = argon2::Argon2::default();
    let mut key = [0u8; 32];
    argon2.hash_password_into(master_password.as_bytes(), salt, &mut key)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    key.zeroize();
    Ok(cipher)
}

fn encrypt_blob(cipher: &XChaCha20Poly1305, plaintext: &[u8]) -> Result<PasswordEntry> {
    let mut nonce_bytes = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow!("Encryption failed: {}", e))?;
    Ok(PasswordEntry {
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

fn decrypt_blob(cipher: &XChaCha20Poly1305, entry: &PasswordEntry) -> Result<Vec<u8>> {
    let nonce = XNonce::from_slice(&entry.nonce);
    cipher
        .decrypt(nonce, entry.ciphertext.as_ref())
        .map_err(|e| anyhow!("Decryption failed: {}", e))
}

/// Parse a decrypted credential blob. Prefers the JSON format; falls back to
/// the legacy `username:password` layout so old vaults keep working.
fn parse_credential(plaintext: Vec<u8>) -> Result<(String, String)> {
    if let Ok(cred) = serde_json::from_slice::<Credential>(&plaintext) {
        return Ok((cred.username, cred.password));
    }
    let data = String::from_utf8(plaintext)?;
    let mut parts = data.splitn(2, ':');
    let username = parts.next().ok_or_else(|| anyhow!("Invalid data format"))?.to_string();
    let password = parts.next().ok_or_else(|| anyhow!("Invalid data format"))?.to_string();
    Ok((username, password))
}

/// Rough Shannon-style entropy estimate (bits) and a label, based on the
/// character classes present and the length.
pub fn estimate_strength(password: &str) -> (f64, &'static str) {
    if password.is_empty() {
        return (0.0, "Empty");
    }
    let mut pool = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += 32;
    }
    let bits = (password.chars().count() as f64) * (pool.max(1) as f64).log2();
    let label = if bits < 40.0 {
        "Weak"
    } else if bits < 70.0 {
        "Fair"
    } else if bits < 100.0 {
        "Strong"
    } else {
        "Very strong"
    };
    (bits, label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    // Helper function to clean up files, ignoring errors if the file doesn't exist
    fn cleanup_file(path: &str) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(format!("{}.tmp", path));
    }

    #[test]
    fn test_uninitialized_state() {
        let test_file = "test_passwords_uninitialized.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);

        let store_result = pm.store_password("https://example.com", "testuser", "testpassword123");
        assert!(store_result.is_err(), "Expected an error when storing a password in an uninitialized manager.");
        assert_eq!(store_result.unwrap_err().to_string(), "Not initialized");

        let get_result = pm.get_password("https://example.com");
        assert!(get_result.is_err(), "Expected an error when getting a password from an uninitialized manager.");
        assert_eq!(get_result.unwrap_err().to_string(), "Not initialized");

        cleanup_file(test_file);
    }

    #[test]
    fn test_new_password_manager() {
        let test_file = "test_passwords_new.enc";
        cleanup_file(test_file); // Ensure clean state before test

        let pm = PasswordManager::new(test_file);
        assert!(!pm.password_file.salt.is_empty(), "Salt should be generated for a new password manager.");
        assert!(pm.is_new_vault(), "A fresh manager should report as a new vault.");

        cleanup_file(test_file);
    }

    #[test]
    fn test_store_and_get_password() {
        let test_file = "test_passwords_store_get.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);
        pm.initialize("test_master_password").expect("Initialization failed");

        let website = "https://example.com";
        let username = "testuser";
        let password = "testpassword123";

        pm.store_password(website, username, password).expect("Storing password failed");

        let (retrieved_username, retrieved_password) = pm.get_password(website).expect("Getting password failed");

        assert_eq!(retrieved_username, username);
        assert_eq!(retrieved_password, password);

        cleanup_file(test_file);
    }

    #[test]
    fn test_get_non_existent_password() {
        let test_file = "test_passwords_non_existent.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);
        pm.initialize("test_master_password").expect("Initialization failed");

        let result = pm.get_password("https://nonexistent.com");
        assert!(result.is_err(), "Expected an error when getting a non-existent password.");

        cleanup_file(test_file);
    }

    #[test]
    fn test_generate_password() {
        let test_file = "test_passwords_generate.enc"; // Not strictly used, but for consistency
        cleanup_file(test_file);

        let pm = PasswordManager::new(test_file);
        let length = 12;
        let password = pm.generate_password(length);
        assert_eq!(password.len(), length, "Generated password has incorrect length.");

        // Optional: Check if password contains characters from the defined CHARSET
        const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()";
        for char_code in password.as_bytes() {
            assert!(CHARSET.contains(char_code), "Generated password contains invalid character.");
        }

        cleanup_file(test_file); // File might not be created, but cleanup is harmless
    }

    #[test]
    fn test_uninitialized_state_errors() {
        let test_file = "test_passwords_uninitialized_errors.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);

        let result_store = pm.store_password("https://example.com", "user", "pass");
        assert!(result_store.is_err(), "Expected error when storing without initialization");
        assert_eq!(result_store.unwrap_err().to_string(), "Not initialized");

        let result_get = pm.get_password("https://example.com");
        assert!(result_get.is_err(), "Expected error when getting without initialization");
        assert_eq!(result_get.unwrap_err().to_string(), "Not initialized");

        cleanup_file(test_file);
    }

    #[test]
    fn test_import_from_csv_basic() {
        let csv_file_path = "test_import_data.csv";
        let pm_file_path = "test_passwords_import.enc";
        cleanup_file(csv_file_path);
        cleanup_file(pm_file_path);

        // Create a temporary CSV file
        let mut file = fs::File::create(csv_file_path).expect("Failed to create test CSV file");
        writeln!(file, "name,url,username,password").expect("Write header failed");
        writeln!(file, "ExampleSite,https://example.com,user1,pass1").expect("Write row 1 failed");
        writeln!(file, "AnotherSite,https://another.org,user2,pass2").expect("Write row 2 failed");
        drop(file); // Ensure file is closed

        let mut pm = PasswordManager::new(pm_file_path);
        pm.initialize("test_master_password").expect("Initialization failed");

        let import_result = pm.import_from_csv(csv_file_path);
        assert!(import_result.is_ok(), "Import from CSV failed: {:?}", import_result.err());
        assert_eq!(import_result.unwrap(), 2, "Expected two imported records");

        // Verify imported passwords
        let (user1_username, user1_password) = pm.get_password("https://example.com").expect("Failed to get password for example.com");
        assert_eq!(user1_username, "user1");
        assert_eq!(user1_password, "pass1");

        let (user2_username, user2_password) = pm.get_password("https://another.org").expect("Failed to get password for another.org");
        assert_eq!(user2_username, "user2");
        assert_eq!(user2_password, "pass2");

        cleanup_file(csv_file_path);
        cleanup_file(pm_file_path);
    }

    #[test]
    fn test_password_with_colons_roundtrip() {
        let test_file = "test_passwords_colon.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);
        pm.initialize("master").expect("init failed");

        let website = "https://colon.example";
        let username = "user:with:colons";
        let password = "p@ss:w0rd:with:many:colons";
        pm.store_password(website, username, password).expect("store failed");

        let (u, p) = pm.get_password(website).expect("get failed");
        assert_eq!(u, username, "username with colons must round-trip");
        assert_eq!(p, password, "password with colons must round-trip");

        cleanup_file(test_file);
    }

    #[test]
    fn test_wrong_master_password_rejected() {
        let test_file = "test_passwords_wrong_master.enc";
        cleanup_file(test_file);

        {
            let mut pm = PasswordManager::new(test_file);
            pm.initialize("correct horse").expect("init failed");
            pm.store_password("https://site.example", "alice", "secret").expect("store failed");
        }

        // Reload from disk and try a wrong master password.
        let mut pm2 = PasswordManager::new(test_file);
        let bad = pm2.initialize("wrong password");
        assert!(bad.is_err(), "Wrong master password must be rejected");
        assert_eq!(bad.unwrap_err().to_string(), "Invalid master password");

        // Correct master password still unlocks.
        let mut pm3 = PasswordManager::new(test_file);
        pm3.initialize("correct horse").expect("correct master should unlock");
        let (u, p) = pm3.get_password("https://site.example").expect("get failed");
        assert_eq!(u, "alice");
        assert_eq!(p, "secret");

        cleanup_file(test_file);
    }

    #[test]
    fn test_delete_password() {
        let test_file = "test_passwords_delete.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);
        pm.initialize("master").expect("init failed");
        pm.store_password("https://a.example", "u", "p").expect("store failed");
        assert_eq!(pm.entry_count(), 1);

        pm.delete_password("https://a.example").expect("delete failed");
        assert_eq!(pm.entry_count(), 0);
        assert!(pm.get_password("https://a.example").is_err());
        assert!(pm.delete_password("https://a.example").is_err(), "deleting a missing entry errors");

        cleanup_file(test_file);
    }

    #[test]
    fn test_list_websites_sorted() {
        let test_file = "test_passwords_list.enc";
        cleanup_file(test_file);

        let mut pm = PasswordManager::new(test_file);
        pm.initialize("master").expect("init failed");
        pm.store_password("https://b.example", "u", "p").unwrap();
        pm.store_password("https://a.example", "u", "p").unwrap();
        pm.store_password("https://c.example", "u", "p").unwrap();

        let sites = pm.list_websites();
        assert_eq!(sites, vec!["https://a.example", "https://b.example", "https://c.example"]);

        cleanup_file(test_file);
    }

    #[test]
    fn test_change_master_password() {
        let test_file = "test_passwords_change_master.enc";
        cleanup_file(test_file);

        {
            let mut pm = PasswordManager::new(test_file);
            pm.initialize("old master").expect("init failed");
            pm.store_password("https://x.example", "bob", "hunter2").expect("store failed");
            pm.change_master_password("new master").expect("change failed");
        }

        // Old master must now fail; new master must work.
        let mut pm_old = PasswordManager::new(test_file);
        assert!(pm_old.initialize("old master").is_err(), "old master must be rejected after change");

        let mut pm_new = PasswordManager::new(test_file);
        pm_new.initialize("new master").expect("new master should unlock");
        let (u, p) = pm_new.get_password("https://x.example").expect("get failed");
        assert_eq!(u, "bob");
        assert_eq!(p, "hunter2");

        cleanup_file(test_file);
    }

    #[test]
    fn test_export_then_import_roundtrip() {
        let src_file = "test_passwords_export_src.enc";
        let dst_file = "test_passwords_export_dst.enc";
        let csv_file = "test_export_roundtrip.csv";
        cleanup_file(src_file);
        cleanup_file(dst_file);
        let _ = fs::remove_file(csv_file);

        let mut src = PasswordManager::new(src_file);
        src.initialize("master").unwrap();
        src.store_password("https://one.example", "u1", "p1").unwrap();
        src.store_password("https://two.example", "u2", "p2:with:colon").unwrap();

        let n = src.export_to_csv(csv_file).expect("export failed");
        assert_eq!(n, 2);

        let mut dst = PasswordManager::new(dst_file);
        dst.initialize("master2").unwrap();
        let imported = dst.import_from_csv(csv_file).expect("import failed");
        assert_eq!(imported, 2);

        let (u, p) = dst.get_password("https://two.example").expect("get failed");
        assert_eq!(u, "u2");
        assert_eq!(p, "p2:with:colon", "colon password must survive export+import");

        cleanup_file(src_file);
        cleanup_file(dst_file);
        let _ = fs::remove_file(csv_file);
    }

    #[test]
    fn test_generate_password_with_options() {
        let pm = PasswordManager::new("test_passwords_genopts.enc");

        // Digits only.
        let opts = GenOptions {
            length: 20,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
        };
        let pw = pm.generate_password_with(&opts).expect("generation failed");
        assert_eq!(pw.len(), 20);
        assert!(pw.chars().all(|c| c.is_ascii_digit()), "digits-only option must yield digits only");

        // No character set selected is an error.
        let none = GenOptions {
            length: 12,
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        assert!(pm.generate_password_with(&none).is_err());

        // Zero length is an error.
        let zero = GenOptions { length: 0, ..GenOptions::default() };
        assert!(pm.generate_password_with(&zero).is_err());
    }

    #[test]
    fn test_estimate_strength_monotonic() {
        let (weak_bits, _) = estimate_strength("aaa");
        let (strong_bits, strong_label) = estimate_strength("Xj9$Kp2@Lq7!Zr4#");
        assert!(strong_bits > weak_bits);
        assert_eq!(strong_label, "Very strong");
        assert_eq!(estimate_strength("").1, "Empty");
    }
}
