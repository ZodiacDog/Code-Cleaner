//! Code Cleaner v2.0 (Rust) - OPT-IN proof-gated AI deep review (port of code_cleaner/review/__init__.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Only with --ai-review: the top-K triage slices (never whole files) go to an OpenAI-compatible
//! /chat/completions endpoint (Ollama, llama.cpp server, vLLM, LM Studio, or any API you configure).
//! Every proposal must carry a reproducer; it is EXECUTED (pytest / cargo test / rosetta) and only a
//! confirmed run becomes a Proven Bug - everything else is dropped (Prove-or-Drop).
//! The HTTP client is std::net::TcpStream (plain http://; for https:// put a local TLS proxy in front).

use crate::findings::{Finding, Step};
use crate::json::{self, Json};
use crate::scrawlflow::Program;
use crate::triage::Row;
use crate::verify;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:11434/v1";
pub const DEFAULT_MODEL: &str = "qwen2.5-coder:7b";

pub const SYSTEM_PROMPT: &str = "You are the deep-review stage of Code Cleaner v2.0, a bug hunter.
You receive compact code slices that a deterministic analyzer ranked as the riskiest.
Report ONLY real bugs you can PROVE with a minimal reproducer. Unproven claims are discarded.
Answer with a JSON array (no prose). Each element:
{\"file\": \"<path as given>\", \"line\": <int>, \"title\": \"<one line>\", \"explanation\": \"<why it is a bug>\",
 \"reproducer\": {\"language\": \"python\" | \"rust\" | \"scrawl\", \"code\": \"<reproducer>\"}}
Reproducer rules - a reproducer must PASS only when the bug is present:
- python: a pytest test (def test_...) or a script that prints CODE_CLEANER_BUG_CONFIRMED; it is run with
  the project directory on PYTHONPATH and must import and call the function named in the slice.
- rust: an integration test file (tests/*.rs) for the crate, e.g. #[test] #[should_panic] calling the function.
- scrawl: \"code\" is the input combination, e.g. \"R1=0 R2=1\", plus \"expect\" (list of yielded integers)
  that the program produces for it.
Return [] if you cannot prove anything.";

#[derive(Clone, Debug)]
pub struct AIConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout: u64,
    pub top_k: usize,
}

impl AIConfig {
    pub fn new(base_url: Option<String>, model: Option<String>, top_k: usize) -> AIConfig {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let base = base_url.filter(|s| !s.is_empty()).or_else(|| env("CODE_CLEANER_AI_BASE_URL")).unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
        AIConfig {
            base_url: base.trim_end_matches('/').to_string(),
            model: model.filter(|s| !s.is_empty()).or_else(|| env("CODE_CLEANER_AI_MODEL")).unwrap_or_else(|| DEFAULT_MODEL.to_string()),
            api_key: std::env::var("CODE_CLEANER_AI_API_KEY").ok(),
            timeout: 120,
            top_k,
        }
    }
}

pub const POLICY_PROVEN: i64 = 1;
pub const POLICY_DROPPED: i64 = 3;
pub const POLICY_NOT_SENT: i64 = 4;

/// Same decision table as scrawl/ai_review_policy.scrawl.
pub fn ai_policy(opted_in: bool, in_top_k: bool, has_reproducer: bool, confirmed: bool) -> i64 {
    if !opted_in || !in_top_k {
        POLICY_NOT_SENT
    } else if has_reproducer && confirmed {
        POLICY_PROVEN
    } else {
        POLICY_DROPPED
    }
}

/// (host, port, path prefix) of an http:// URL.
pub fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.starts_with("https://") {
        return Err("https:// endpoints are not supported by the std-only Rust build (no TLS); use the Python implementation or a local http:// proxy".into());
    } else {
        return Err(format!("unsupported URL '{}'", url));
    };
    let (hostport, path) = match rest.find('/') {
        Some(k) => (&rest[..k], rest[k..].to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = if hostport.starts_with('[') {
        let end = hostport.find(']').ok_or("bad IPv6 host")?;
        let h = hostport[1..end].to_string();
        let p = hostport[end + 1..].strip_prefix(':').map(|p| p.parse::<u16>().map_err(|e| e.to_string())).transpose()?.unwrap_or(80);
        (h, p)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|e| format!("bad port: {}", e))?),
            None => (hostport.to_string(), 80),
        }
    };
    Ok((host, port, path))
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let line_end = match body[i..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => i + p,
            None => break,
        };
        let size_s = String::from_utf8_lossy(&body[i..line_end]);
        let size = usize::from_str_radix(size_s.split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
        i = line_end + 2;
        if size == 0 {
            break;
        }
        let end = (i + size).min(body.len());
        out.extend_from_slice(&body[i..end]);
        i = end + 2;
    }
    out
}

/// POST JSON over HTTP/1.1 and return (status, body).
pub fn http_post_json(url: &str, body: &str, api_key: Option<&str>, timeout: u64) -> Result<(u16, String), String> {
    let (host, port, path) = parse_http_url(url)?;
    let addr = (host.as_str(), port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("cannot resolve host")?;
    let t = Duration::from_secs(timeout.max(1));
    let mut s = TcpStream::connect_timeout(&addr, t).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(t)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(t)).map_err(|e| e.to_string())?;
    let host_hdr = if port == 80 { host.clone() } else { format!("{}:{}", host, port) };
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nUser-Agent: code-cleaner-rs/{}\r\nContent-Length: {}\r\nConnection: close\r\n",
        if path.is_empty() { "/" } else { &path },
        host_hdr,
        crate::findings::VERSION,
        body.len()
    );
    if let Some(k) = api_key {
        if !k.is_empty() {
            req.push_str(&format!("Authorization: Bearer {}\r\n", k));
        }
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut payload = raw[split + 4..].to_vec();
    let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("malformed HTTP status line")?;
    let lower = head.to_ascii_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        payload = decode_chunked(&payload);
    } else if let Some(cl) = lower.lines().find_map(|l| l.strip_prefix("content-length:")) {
        if let Ok(n) = cl.trim().parse::<usize>() {
            payload.truncate(n);
        }
    }
    Ok((status, String::from_utf8_lossy(&payload).into_owned()))
}

pub fn chat(cfg: &AIConfig, messages: &[(String, String)]) -> Result<String, String> {
    let msgs: Vec<Json> = messages.iter().map(|(r, c)| Json::obj().with("role", Json::s(r)).with("content", Json::s(c))).collect();
    let body = Json::obj().with("model", Json::s(&cfg.model)).with("messages", Json::Arr(msgs)).with("temperature", Json::Int(0)).dump(None, false);
    let (status, text) = http_post_json(&format!("{}/chat/completions", cfg.base_url), &body, cfg.api_key.as_deref(), cfg.timeout)?;
    if !(200..300).contains(&status) {
        return Err(format!("HTTP Error {}", status));
    }
    let data = json::parse(&text)?;
    data.get("choices")
        .and_then(|c| c.idx(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "response has no choices[0].message.content".to_string())
}

/// Extract the JSON array from a model answer (first '[' to last ']', like re.search(r"\[.*\]", re.S)).
pub fn parse_proposals(text: &str) -> Vec<Json> {
    let (a, b) = match (text.find('['), text.rfind(']')) {
        (Some(a), Some(b)) if b > a => (a, b),
        _ => return Vec::new(),
    };
    match json::parse(&text[a..=b]) {
        Ok(Json::Arr(v)) => v.into_iter().filter(|d| d.is_obj()).collect(),
        _ => Vec::new(),
    }
}

pub fn build_prompt(slices: &[Row]) -> String {
    let mut parts = vec![format!("Review these {} slices (highest risk first).", slices.len())];
    for s in slices {
        parts.push(format!("=== {} :: {} (risk score {}) ===", s.file, s.function, s.score));
        parts.push(s.slice.as_ref().map(|x| x.text.clone()).unwrap_or_default());
    }
    parts.join("\n")
}

/// Python int(prop.get("line") or 0).
pub fn prop_line(prop: &Json) -> Option<i64> {
    match prop.get("line") {
        None | Some(Json::Null) => Some(0),
        Some(Json::Bool(b)) => Some(*b as i64),
        Some(Json::Int(i)) => Some(*i),
        Some(Json::Float(f)) => Some(f.trunc() as i64),
        Some(Json::Str(s)) if s.is_empty() => Some(0),
        Some(Json::Str(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// The reviewed slice that contains the proposal's file:line (innermost unit wins).
pub fn slice_at<'a>(slices: &'a [Row], prop: &Json) -> Option<&'a Row> {
    let line = prop_line(prop)?;
    let file = prop.get("file").and_then(|f| f.as_str())?;
    slices.iter().filter(|s| s.file == file && s.line <= line && line <= s.end_line).min_by_key(|s| (s.end_line - s.line, s.line))
}

fn st(s: &str, detail: &str) -> Json {
    Json::obj().with("status", Json::s(s)).with("detail", Json::s(detail))
}

fn verify_proposal(prop: &Json, slices: &[Row], sources: &BTreeMap<String, String>, rosetta: Option<&str>) -> Json {
    let rep = prop.get("reproducer").cloned().unwrap_or(Json::obj());
    let lang = rep.get("language").and_then(|l| l.as_str()).unwrap_or("").to_string();
    let code = rep.get("code").and_then(|c| c.as_str()).unwrap_or("").to_string();
    let target = match slice_at(slices, prop) {
        Some(t) => t,
        None => return st("rejected", "file:line is not inside one of the reviewed slices"),
    };
    if code.is_empty() {
        return st("rejected", "no reproducer");
    }
    let simple = target.function.rsplit('.').next().unwrap_or("");
    let mut fname = simple.rsplit("::").next().unwrap_or("").to_string();
    if fname.starts_with('<') {
        let base = std::path::Path::new(&target.file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        fname = base;
    }
    match lang.as_str() {
        "python" => {
            let abs = std::fs::canonicalize(&target.file).ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned())).unwrap_or_else(|| ".".into());
            verify::run_python_reproducer(&code, &abs, 60, Some(&fname))
        }
        "rust" => match verify::find_crate(&target.file) {
            None => st("rejected", &format!("no Cargo.toml above {}", target.file)),
            Some(c) => verify::run_rust_reproducer(&c, &code, 900, Some(&fname)),
        },
        "scrawl" => {
            let ros = match rosetta {
                Some(r) => r,
                None => return st("unavailable", "rosetta 1.4.0 not installed"),
            };
            let prog = Program::new(sources.get(&target.file).map(|s| s.as_str()).unwrap_or(""));
            let vals = verify::parse_assign(&code);
            let bits: Vec<u64> = prog.inputs().iter().map(|i| *vals.get(&i.0).unwrap_or(&0)).collect();
            let (text, _) = prog.render(&bits);
            let real = verify::run_text(ros, &text);
            let expect: Option<Vec<u64>> = rep.get("expect").and_then(|e| e.as_arr()).map(|a| a.iter().map(|x| x.as_i64().unwrap_or(-1) as u64).collect());
            let ok = expect.is_some() && real.yields == expect;
            let shown = match &real.yields {
                Some(y) => format!("[{}]", y.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ")),
                None => "None".into(),
            };
            st(if ok { "confirmed" } else { "not-confirmed" }, &format!("rosetta yielded {}", shown))
        }
        other => st("rejected", &format!("unknown reproducer language '{}'", other)),
    }
}

fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(n)..].iter().collect()
}

/// Send the top-K slices, verify every proposal. Returns (summary without proven, proven findings).
pub fn review(
    slices: &[Row],
    sources: &BTreeMap<String, String>,
    cfg: &AIConfig,
    classify: &mut dyn FnMut(bool, bool, bool) -> Result<i64, String>,
) -> Result<(Json, Vec<Finding>), String> {
    let chosen = &slices[..cfg.top_k.min(slices.len())];
    let mut result = Json::obj()
        .with("enabled", Json::Bool(true))
        .with("endpoint", Json::s(&cfg.base_url))
        .with("model", Json::s(&cfg.model))
        .with("slices_sent", Json::Int(chosen.len() as i64))
        .with("proposals", Json::Int(0));
    let mut proven: Vec<Finding> = Vec::new();
    let mut dropped: Vec<Json> = Vec::new();
    if chosen.is_empty() {
        result.set("dropped", Json::Arr(dropped));
        return Ok((result, proven));
    }
    let answer = match chat(cfg, &[("system".into(), SYSTEM_PROMPT.into()), ("user".into(), build_prompt(chosen))]) {
        Ok(a) => a,
        Err(e) => {
            result.set("dropped", Json::Arr(dropped));
            result.set("error", Json::s(&format!("AI endpoint failed: {}", e)));
            return Ok((result, proven));
        }
    };
    let proposals = parse_proposals(&answer);
    result.set("proposals", Json::Int(proposals.len() as i64));
    let (rosetta, _) = verify::find_rosetta();
    for prop in &proposals {
        let ver = verify_proposal(prop, chosen, sources, rosetta.as_deref());
        let confirmed = ver.get("status").and_then(|s| s.as_str()) == Some("confirmed");
        let rep = prop.get("reproducer");
        let has_rep = rep.and_then(|r| r.get("code")).map(|c| !matches!(c, Json::Null | Json::Bool(false)) && c.as_str() != Some("")).unwrap_or(false);
        let decision = ai_policy(true, true, has_rep, confirmed);
        if (decision == POLICY_PROVEN) != (classify(confirmed, true, false)? == verify::PROVEN) {
            return Err("ai_review_policy and verify_gate disagree".into());
        }
        let lang = rep.and_then(|r| r.get("language")).cloned().unwrap_or(Json::Null);
        let detail = match ver.get("detail") {
            Some(Json::Str(s)) => s.clone(),
            Some(o) => o.dump(None, false),
            None => String::new(),
        };
        let entry = Json::obj()
            .with("file", prop.get("file").cloned().unwrap_or(Json::Null))
            .with("line", prop.get("line").cloned().unwrap_or(Json::Null))
            .with("title", prop.get("title").cloned().unwrap_or(Json::Null))
            .with("reproducer_language", lang.clone())
            .with("verification", ver.get("status").cloned().unwrap_or(Json::Null))
            .with("detail", Json::s(&tail(&detail, 400)))
            .with("policy", Json::Int(decision));
        if decision == POLICY_PROVEN {
            let line = prop_line(prop).unwrap_or(0);
            let target = slice_at(chosen, prop).map(|t| t.function.clone()).unwrap_or_default();
            let title = match prop.get("title") {
                Some(Json::Str(s)) if !s.is_empty() => s.clone(),
                _ => "AI-reported bug".to_string(),
            };
            let expl: String = crate::report::py_str(prop.get("explanation")).chars().take(300).collect();
            let expl = if prop.get("explanation").is_none() { String::new() } else { expl };
            let f = Finding::new("AI-PROVEN-BUG", prop.get("file").and_then(|f| f.as_str()).unwrap_or(""), line, &target, format!("{} (reproducer confirmed)", title))
                .ev("proven", "reproduced")
                .tr(vec![
                    Step { line, note: format!("AI proposal: {}", expl) },
                    Step { line, note: format!("reproducer ({}) executed: confirmed", crate::report::py_str(Some(&lang))) },
                ]);
            proven.push(f);
        } else {
            dropped.push(entry);
        }
    }
    result.set("dropped", Json::Arr(dropped));
    Ok((result, proven))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn url_parsing() {
        assert_eq!(parse_http_url("http://127.0.0.1:11434/v1").unwrap(), ("127.0.0.1".into(), 11434, "/v1".into()));
        assert_eq!(parse_http_url("http://localhost").unwrap(), ("localhost".into(), 80, "".into()));
        assert!(parse_http_url("https://api.example.com/v1").is_err());
    }

    #[test]
    fn proposals_from_prose() {
        let p = parse_proposals("Sure!\n~~~json\n[{\"file\": \"a.py\", \"line\": 3}, 5]\n~~~\n");
        assert_eq!(p.len(), 1);
        assert!(parse_proposals("no json here").is_empty());
        assert_eq!(prop_line(&Json::obj().with("line", Json::s("7"))), Some(7));
    }

    #[test]
    fn policy_table() {
        assert_eq!(ai_policy(false, true, true, true), POLICY_NOT_SENT);
        assert_eq!(ai_policy(true, false, true, true), POLICY_NOT_SENT);
        assert_eq!(ai_policy(true, true, true, true), POLICY_PROVEN);
        assert_eq!(ai_policy(true, true, true, false), POLICY_DROPPED);
        assert_eq!(ai_policy(true, true, false, true), POLICY_DROPPED);
    }

    /// A one-shot mock OpenAI-compatible server on 127.0.0.1 (chunked response).
    fn mock(answer: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = s.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                    let cl: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap_or(0);
                    if buf.len() >= p + 4 + cl {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let body = Json::obj()
                .with("choices", Json::Arr(vec![Json::obj().with("message", Json::obj().with("role", Json::s("assistant")).with("content", Json::s(answer)))]))
                .dump(None, false);
            let half = body.len() / 2;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                half,
                &body[..half],
                body.len() - half,
                &body[half..]
            );
            s.write_all(resp.as_bytes()).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        (format!("http://127.0.0.1:{}/v1", port), h)
    }

    #[test]
    fn chat_against_mock_server() {
        let (url, h) = mock("[]");
        let mut cfg = AIConfig::new(Some(url), Some("m".into()), 5);
        cfg.api_key = Some("k123".into());
        let out = chat(&cfg, &[("user".into(), "hi".into())]).unwrap();
        assert_eq!(out, "[]");
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /v1/chat/completions HTTP/1.1"));
        assert!(req.contains("Authorization: Bearer k123"));
        assert!(req.contains("\"model\": \"m\""));
    }

    fn row(file: &str, line: i64, end_line: i64) -> Row {
        Row {
            file: file.into(),
            function: "f".into(),
            line,
            end_line,
            score: 9,
            proven: 0,
            warnings: 0,
            complexity: 1,
            exposed: false,
            unsafe_blocks: 0,
            sink_calls: 0,
            slice: Some(crate::triage::Slice { callers: vec![], callees: vec![], types: vec![], text: "def f(): pass".into() }),
        }
    }

    #[test]
    fn prove_or_drop_end_to_end() {
        // a proposal without a reproducer is dropped; a proposal outside the slices is rejected
        let (url, h) = mock("[{\"file\": \"x.py\", \"line\": 2, \"title\": \"t\", \"reproducer\": {\"language\": \"python\", \"code\": \"\"}}, {\"file\": \"y.py\", \"line\": 1, \"title\": \"u\", \"reproducer\": {\"language\": \"python\", \"code\": \"print(1)\"}}]");
        let cfg = AIConfig::new(Some(url), Some("m".into()), 5);
        let mut cls = |a: bool, b: bool, c: bool| Ok(verify::classify(a, b, c));
        let (res, proven) = review(&[row("x.py", 1, 3)], &BTreeMap::new(), &cfg, &mut cls).unwrap();
        h.join().unwrap();
        assert!(proven.is_empty());
        assert_eq!(res.get("proposals").unwrap().as_i64(), Some(2));
        let d = res.get("dropped").unwrap().as_arr().unwrap();
        assert_eq!(d[0].get("verification").unwrap().as_str(), Some("rejected"));
        assert_eq!(d[1].get("detail").unwrap().as_str(), Some("file:line is not inside one of the reviewed slices"));
    }

    #[test]
    fn endpoint_down_is_reported_not_fatal() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let cfg = AIConfig::new(Some(format!("http://127.0.0.1:{}/v1", port)), None, 5);
        let mut cls = |a: bool, b: bool, c: bool| Ok(verify::classify(a, b, c));
        let (res, _) = review(&[row("x.py", 1, 1)], &BTreeMap::new(), &cfg, &mut cls).unwrap();
        assert!(res.get("error").unwrap().as_str().unwrap().starts_with("AI endpoint failed"));
    }
}
