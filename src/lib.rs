//! Biblioteca do gerenciador de senhas CLI.
//!
//! Expõe o módulo de criptografia (`crypto`) e de armazenamento (`storage`).

pub mod crypto;
pub mod storage;

#[cfg(test)]
mod tests {
    use super::crypto::*;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let key = derive_key("senha-mestra-super-secreta");
        let nonce = random_nonce();
        let plaintext = "minha-senha-do-gmail-123!";

        let ciphertext = encrypt(&key, &nonce, plaintext).expect("deve cifrar");
        let decrypted = decrypt(&key, &nonce, &ciphertext).expect("deve decifrar");

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let key1 = derive_key("senha-mestra-1");
        let key2 = derive_key("senha-mestra-2");
        let nonce = random_nonce();
        let plaintext = "segredo";

        let ciphertext = encrypt(&key1, &nonce, plaintext).expect("deve cifrar");
        let result = decrypt(&key2, &nonce, &ciphertext);

        assert!(result.is_err(), "decifrar com chave errada deve falhar");
    }

    #[test]
    fn nonce_hex_roundtrip() {
        let nonce = random_nonce();
        let hex = nonce_to_hex(&nonce);
        let back = hex_to_nonce(&hex).expect("hex válido");
        assert_eq!(nonce, back);
    }

    #[test]
    fn derive_key_is_deterministic() {
        let k1 = derive_key("abc");
        let k2 = derive_key("abc");
        assert_eq!(k1, k2);
        assert_ne!(k1, derive_key("abd"));
    }
}
