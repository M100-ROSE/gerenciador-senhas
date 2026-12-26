//! Módulo de criptografia: AES-256-GCM com derivação de chave via SHA-256.
//!
//! Cada senha armazenada é cifrada com uma chave de 32 bytes derivada da
//! senha mestra informada pelo usuário e um nonce aleatório por operação.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use sha2::{Digest, Sha256};

/// Tamanho do nonce usado pelo AES-GCM (96 bits = 12 bytes).
pub const NONCE_LEN: usize = 12;

/// Deriva uma chave de 256 bits a partir de uma senha mestra usando SHA-256.
pub fn derive_key(master_password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master_password.as_bytes());
    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

/// Cifra `plaintext` com AES-256-GCM usando a chave e o nonce fornecidos.
///
/// Retorna o texto cifrado (ciphertext + tag de autenticação).
pub fn encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plaintext: &str) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| format!("erro ao cifrar: {e}"))
}

/// Decifra `ciphertext` com AES-256-GCM usando a chave e o nonce fornecidos.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<String, String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    let bytes = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("erro ao decifrar: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("utf8 inválido: {e}"))
}

/// Gera um nonce aleatório criptograficamente seguro.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    use rand::RngCore;
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Serializa um nonce como string hexadecimal.
pub fn nonce_to_hex(nonce: &[u8; NONCE_LEN]) -> String {
    hex::encode(nonce)
}

/// Desserializa um nonce em string hexadecimal.
pub fn hex_to_nonce(s: &str) -> Result<[u8; NONCE_LEN], String> {
    let bytes = hex::decode(s).map_err(|e| format!("hex inválido: {e}"))?;
    if bytes.len() != NONCE_LEN {
        return Err(format!(
            "tamanho de nonce inválido: esperado {NONCE_LEN}, recebido {}",
            bytes.len()
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes);
    Ok(nonce)
}
