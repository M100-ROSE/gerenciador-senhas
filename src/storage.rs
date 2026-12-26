//! Módulo de armazenamento: persistência em arquivo JSON.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Registro de uma senha cifrada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// Nome do serviço (ex.: "github", "email").
    pub service: String,
    /// Usuário/login associado ao serviço.
    pub username: String,
    /// Nonce em hexadecimal usado na cifra.
    pub nonce: String,
    /// Texto cifrado em hexadecimal (ciphertext + tag).
    pub ciphertext: String,
}

/// Conjunto de entradas do cofre persistido em JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Vault {
    pub entries: Vec<Entry>,
}

impl Vault {
    /// Carrega o cofre de um arquivo JSON (retorna vazio se não existir).
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Vault::default());
        }
        let content = fs::read_to_string(path).map_err(|e| format!("erro lendo {path:?}: {e}"))?;
        if content.trim().is_empty() {
            return Ok(Vault::default());
        }
        serde_json::from_str(&content).map_err(|e| format!("erro parse JSON: {e}"))
    }

    /// Salva o cofre em um arquivo JSON.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| format!("erro serializando JSON: {e}"))?;
        fs::write(path, content).map_err(|e| format!("erro escrevendo {path:?}: {e}"))
    }

    /// Adiciona ou substitui uma entrada pelo nome do serviço.
    pub fn upsert(&mut self, entry: Entry) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.service == entry.service)
        {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Remove a entrada de um serviço. Retorna true se algo foi removido.
    pub fn remove(&mut self, service: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.service != service);
        self.entries.len() != before
    }

    /// Busca uma entrada pelo nome do serviço.
    pub fn find(&self, service: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.service == service)
    }
}
