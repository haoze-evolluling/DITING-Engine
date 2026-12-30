pub fn build_key(
    prefix: &str,
    app: &str,
    dest: &str,
    port: i32,
    protocol: i32,
    reason: &str,
) -> String {
    let mut out = String::with_capacity(prefix.len() + app.len() + dest.len() + reason.len() + 40);
    push_field(&mut out, prefix);
    out.push('|');
    push_field(&mut out, app);
    out.push('|');
    push_field(&mut out, dest);
    out.push('|');
    out.push_str(&port.to_string());
    out.push('|');
    out.push_str(&protocol.to_string());
    if !reason.is_empty() {
        out.push('|');
        push_field(&mut out, reason);
    }
    out
}

fn push_field(out: &mut String, value: &str) {
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
}

#[cfg(test)]
mod tests;
