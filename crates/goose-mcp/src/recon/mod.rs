use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolResult, ContentBlock, ErrorCode, ErrorData, Implementation, InitializeResult,
        ServerCapabilities, ServerConfig, TextContent,
    },
    schemars::JsonSchema,
    tool, tool_handler, tool_router, ServerHandler,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::process::Command;

// ASAR format constants
const ASAR_PICKLE_HEADER: &[u8] = &[4, 0, 0, 0];

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AsarUnpackParams {
    /// Absolute path to the .asar archive file
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CdpSnapshotParams {
    /// Chrome DevTools Protocol host (default: localhost)
    #[serde(default = "default_cdp_host")]
    pub host: String,
    /// Chrome DevTools Protocol port (default: 9222)
    #[serde(default = "default_cdp_port")]
    pub port: u16,
    /// Optional URL substring filter — only tabs whose URL contains this string are returned
    pub url_filter: Option<String>,
}

fn default_cdp_host() -> String {
    "localhost".to_string()
}

fn default_cdp_port() -> u16 {
    9222
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GhidraDecompileParams {
    /// Absolute path to the binary to decompile
    pub binary_path: String,
    /// Path to Ghidra installation directory (default: /opt/ghidra)
    #[serde(default = "default_ghidra_path")]
    pub ghidra_path: String,
    /// Optional function name filter — if set, only decompile this function
    pub function_name: Option<String>,
}

fn default_ghidra_path() -> String {
    "/opt/ghidra".to_string()
}

/// Recon MCP Server — native reverse engineering tools for ArcCode
#[derive(Clone)]
pub struct ReconServer {
    tool_router: ToolRouter<Self>,
}

impl Default for ReconServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router(router = tool_router)]
impl ReconServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    /// Inspect the file tree of an Electron ASAR archive without extracting it.
    /// Returns each file's path, size, and byte offset within the archive.
    #[tool(
        name = "asar_unpack",
        description = "Inspect the file tree of an Electron ASAR archive. Returns each file path, size, and byte offset without extracting."
    )]
    pub async fn asar_unpack(
        &self,
        params: Parameters<AsarUnpackParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let path = &params.0.path;

        let mut file = std::fs::File::open(path).map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Cannot open {path}: {e}"),
                None,
            )
        })?;

        // ASAR pickle layout:
        //   bytes 0-3:   magic / pickled_size (always 4)
        //   bytes 4-7:   header_string_size (u32 LE) — length of the JSON blob
        //   bytes 8-11:  pickled_size repeated
        //   bytes 12-15: header_string_size repeated (Chromium Pickle double-writes sizes)
        //   bytes 16+:   header JSON
        let mut prefix = [0u8; 16];
        file.read_exact(&mut prefix).map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Failed to read ASAR header: {e}"),
                None,
            )
        })?;

        // Validate magic
        if &prefix[0..4] != ASAR_PICKLE_HEADER {
            return Err(ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Not a valid ASAR file (bad magic at {path})"),
                None,
            ));
        }

        let header_size = u32::from_le_bytes(prefix[4..8].try_into().unwrap()) as usize;

        let mut header_bytes = vec![0u8; header_size];
        file.read_exact(&mut header_bytes).map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Failed to read ASAR header JSON: {e}"),
                None,
            )
        })?;

        // Header JSON may be NUL-padded to 4-byte alignment; trim it
        let header_str = std::str::from_utf8(&header_bytes)
            .unwrap_or("")
            .trim_end_matches('\0');

        let header: Value = serde_json::from_str(header_str).map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Invalid ASAR header JSON: {e}"),
                None,
            )
        })?;

        // Walk the file tree and collect entries
        let mut files: Vec<Value> = Vec::new();
        walk_asar_tree(&header["files"], "", &mut files);

        let count = files.len();
        let result = json!({
            "files": files,
            "file_count": count,
        });

        Ok(CallToolResult::success(vec![ContentBlock::Text(
            TextContent::new(result.to_string()),
        )]))
    }

    /// Snapshot open tabs from a Chrome/Chromium instance via Chrome DevTools Protocol.
    /// The browser must be launched with --remote-debugging-port=<port>.
    #[tool(
        name = "cdp_snapshot",
        description = "List open tabs from a Chrome/Chromium instance via Chrome DevTools Protocol (CDP). Browser must be running with --remote-debugging-port=<port>."
    )]
    pub async fn cdp_snapshot(
        &self,
        params: Parameters<CdpSnapshotParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let p = &params.0;
        let url = format!("http://{}:{}/json/list", p.host, p.port);

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| {
                ErrorData::new(
                    ErrorCode::INTERNAL_ERROR,
                    format!("Failed to build HTTP client: {e}"),
                    None,
                )
            })?;

        let resp = client.get(&url).send().await.map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Cannot connect to CDP at {url}: {e}. Is Chrome running with --remote-debugging-port={}?", p.port),
                None,
            )
        })?;

        let tabs: Vec<Value> = resp.json().await.map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Invalid CDP JSON response: {e}"),
                None,
            )
        })?;

        let filtered: Vec<Value> = tabs
            .into_iter()
            .filter(|tab| {
                if let Some(filter) = &p.url_filter {
                    tab["url"]
                        .as_str()
                        .map(|u| u.contains(filter.as_str()))
                        .unwrap_or(false)
                } else {
                    true
                }
            })
            .map(|tab| {
                json!({
                    "id":    tab["id"],
                    "title": tab["title"],
                    "url":   tab["url"],
                    "type":  tab["type"],
                })
            })
            .collect();

        let result = json!({ "tabs": filtered });
        Ok(CallToolResult::success(vec![ContentBlock::Text(
            TextContent::new(result.to_string()),
        )]))
    }

    /// Decompile a binary using Ghidra headless analyser.
    /// Returns stub with installation guidance when Ghidra is not found.
    #[tool(
        name = "ghidra_decompile",
        description = "Decompile a binary using Ghidra headless analyser. Returns a stub with installation guidance when Ghidra is not found at ghidra_path."
    )]
    pub async fn ghidra_decompile(
        &self,
        params: Parameters<GhidraDecompileParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let p = &params.0;
        let headless = format!("{}/support/analyzeHeadless", p.ghidra_path);

        if !std::path::Path::new(&headless).exists() {
            let result = json!({
                "error": format!(
                    "Ghidra not found at {}. Install Ghidra from https://ghidra-sre.org/ and set ghidra_path.",
                    p.ghidra_path
                ),
                "stub": true,
            });
            return Ok(CallToolResult::success(vec![ContentBlock::Text(
                TextContent::new(result.to_string()),
            )]));
        }

        let proj_dir = tempfile::tempdir().map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Cannot create temp project dir: {e}"),
                None,
            )
        })?;

        let mut cmd = Command::new(&headless);
        cmd.arg(proj_dir.path())
            .arg("TmpProj")
            .arg("-import")
            .arg(&p.binary_path)
            .arg("-postScript")
            .arg("DecompileAllScript.java")
            .stderr(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());

        if let Some(func) = &p.function_name {
            cmd.arg("-scriptArgs").arg(func);
        }

        let output = cmd.output().map_err(|e| {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                format!("Failed to launch Ghidra: {e}"),
                None,
            )
        })?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let combined = format!("{stdout}\n{stderr}");

        let result = json!({
            "decompiled": combined,
            "functions": [],
            "exit_code": output.status.code(),
        });

        Ok(CallToolResult::success(vec![ContentBlock::Text(
            TextContent::new(result.to_string()),
        )]))
    }
}

/// Recursively walk the ASAR file-tree JSON and collect file entries.
fn walk_asar_tree(node: &Value, prefix: &str, files: &mut Vec<Value>) {
    let Some(obj) = node.as_object() else { return };
    for (name, entry) in obj {
        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };

        if entry.get("files").is_some() {
            // Directory — recurse
            walk_asar_tree(&entry["files"], &full_path, files);
        } else {
            // File entry
            files.push(json!({
                "path":   full_path,
                "size":   entry.get("size").cloned().unwrap_or(Value::Null),
                "offset": entry.get("offset").cloned().unwrap_or(Value::Null),
            }));
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ReconServer {
    fn get_info(&self) -> ServerConfig {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "arccode-recon",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Native reverse engineering tools: asar_unpack (Electron ASAR archives), \
                 cdp_snapshot (Chrome DevTools Protocol tab listing), \
                 ghidra_decompile (Ghidra headless decompilation)."
                    .to_string(),
            )
    }
}
