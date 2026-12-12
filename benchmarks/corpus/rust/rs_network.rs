// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::io::Read;
use std::net::TcpStream;

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = [0u8; 256];
    stream.read(&mut buf)?;
    let len = buf[0] as usize;
    Ok(buf[1..1 + len].to_vec()) // BUG: RS-TAINT-INDEX
}

fn safe_read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf)?;
    let len = buf[0] as usize;
    if 1 + len > n || 1 + len > buf.len() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "short frame"));
    }
    Ok(buf[1..1 + len].to_vec()) // SAFE
}
