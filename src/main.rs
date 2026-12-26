//! CLI do gerenciador de senhas.
//!
//! Uso:
//!   gerenciador-senhas <comando> [args] --master <senha-mestra>
//!
//! Comandos:
//!   add <servico> <usuario> <senha>   Adiciona/atualiza uma senha
//!   list                              Lista os serviços armazenados
//!   search <servico>                  Busca e decifra a senha de um serviço
//!   remove <servico>                  Remove a senha de um serviço

use gerenciador_senhas::crypto::{
    decrypt, derive_key, encrypt, hex_to_nonce, nonce_to_hex, random_nonce,
};
use gerenciador_senhas::storage::{Entry, Vault};
use std::env;
use std::path::PathBuf;
use std::process;

fn vault_path() -> PathBuf {
    env::var("VAULT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("vault.json"))
}

fn print_usage() {
    eprintln!(
        "Uso:\n  gerenciador-senhas add <servico> <usuario> <senha> --master <senha-mestra>\n  gerenciador-senhas list\n  gerenciador-senhas search <servico> --master <senha-mestra>\n  gerenciador-senhas remove <servico>"
    );
}

/// Extrai o valor da flag `--master` dos argumentos, retornando o vetor sem ela.
fn extract_master(args: &[String]) -> (Vec<String>, Option<String>) {
    let mut rest = Vec::new();
    let mut master = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--master" && i + 1 < args.len() {
            master = Some(args[i + 1].clone());
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    (rest, master)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        process::exit(1);
    }

    let (rest, master) = extract_master(&args);
    let command = rest.first().map(String::as_str).unwrap_or("");
    let path = vault_path();

    let result: Result<(), String> = match command {
        "add" => {
            let master = master.ok_or_else(|| "informe --master <senha-mestra>".to_string())?;
            let (service, username, password) = match (&rest.get(1), &rest.get(2), &rest.get(3)) {
                (Some(s), Some(u), Some(p)) => (s, u, p),
                _ => return fail("uso: add <servico> <usuario> <senha> --master <senha-mestra>"),
            };
            let key = derive_key(&master);
            let nonce = random_nonce();
            let ciphertext = encrypt(&key, &nonce, password)?;
            let entry = Entry {
                service: service.clone(),
                username: username.clone(),
                nonce: nonce_to_hex(&nonce),
                ciphertext: hex::encode(ciphertext),
            };
            let mut vault = Vault::load(&path)?;
            vault.upsert(entry);
            vault.save(&path)?;
            println!("Senha de '{service}' salva.");
            Ok(())
        }
        "list" => {
            let vault = Vault::load(&path)?;
            if vault.entries.is_empty() {
                println!("Nenhuma senha armazenada.");
            } else {
                for e in &vault.entries {
                    println!("{}\t{}", e.service, e.username);
                }
            }
            Ok(())
        }
        "search" => {
            let master = master.ok_or_else(|| "informe --master <senha-mestra>".to_string())?;
            let service = rest
                .get(1)
                .ok_or_else(|| "uso: search <servico> --master <senha-mestra>".to_string())?;
            let vault = Vault::load(&path)?;
            let entry = vault
                .find(service)
                .ok_or_else(|| format!("serviço '{service}' não encontrado"))?;
            let key = derive_key(&master);
            let nonce = hex_to_nonce(&entry.nonce)?;
            let ciphertext =
                hex::decode(&entry.ciphertext).map_err(|e| format!("hex inválido: {e}"))?;
            let password = decrypt(&key, &nonce, &ciphertext)?;
            println!("{}\t{}\t{}", entry.service, entry.username, password);
            Ok(())
        }
        "remove" => {
            let service = rest
                .get(1)
                .ok_or_else(|| "uso: remove <servico>".to_string())?;
            let mut vault = Vault::load(&path)?;
            if vault.remove(service) {
                vault.save(&path)?;
                println!("Senha de '{service}' removida.");
            } else {
                println!("Serviço '{service}' não encontrado.");
            }
            Ok(())
        }
        _ => Err(format!("comando desconhecido: {command}")),
    };

    if let Err(e) = result {
        fail(&e);
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("Erro: {msg}");
    process::exit(1);
}
