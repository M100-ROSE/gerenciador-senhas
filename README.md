# gerenciador-senhas

Gerenciador de senhas CLI em Rust com criptografia AES-256-GCM e armazenamento em arquivo JSON.

## Tecnologias

- Rust
- `aes-gcm` — cifra AES-256-GCM
- `serde` / `serde_json` — serialização JSON do cofre
- `rand` — geração de nonces aleatórios
- `sha2` — derivação da chave a partir da senha mestra
- `hex` — codificação de nonce e ciphertext

## Como funciona

Cada senha é cifrada com AES-256-GCM. A chave de 256 bits é derivada da
senha mestra via SHA-256 e um nonce aleatório de 12 bytes é gerado por
operação. O cofre é salvo em `vault.json` (ou no caminho definido pela
variável de ambiente `VAULT_PATH`).

> Aviso: derivar a chave com um único SHA-256 é adequado para fins didáticos.
> Em produção, use KDFs com custo (Argon2, scrypt ou PBKDF2).

## Comandos

```bash
cargo run -- add github alice "minha-senha-secreta" --master "minha-senha-mestra"
cargo run -- list
cargo run -- search github --master "minha-senha-mestra"
cargo run -- remove github
```

## Testes

```bash
cargo test
```

## Build

```bash
cargo build --release
```
