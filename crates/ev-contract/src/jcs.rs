//! RFC 8785 JSON Canonicalization Scheme (JCS) serializer and strict duplicate-key parser.

use serde_json::{Map, Number, Value};
use std::fmt::Write;

use crate::{sha256::sha256_hex, ContractError};

/// Maximum exact signed integer representable without precision loss in IEEE-754 binary64 (`2^53 - 1`).
pub const IEEE754_MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// Minimum exact signed integer representable without precision loss in IEEE-754 binary64 (`-(2^53 - 1)`).
pub const IEEE754_MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
const MAX_JSON_DEPTH: usize = 128;

/// Parse JSON strictly, rejecting duplicate object keys at any nesting depth (including
/// keys that become equal after JSON string unescaping), lone UTF-16 surrogates,
/// non-finite numbers, nesting depth > 128, and trailing non-whitespace bytes.
/// Uses Rust std's exact Eisel-Lemire `f64::from_str` so 16+ digit IEEE-754 binary64
/// floats round-trip without `serde_json` default-feature precision loss.
pub fn parse_json_strict_no_dup_keys(input: &str) -> Result<Value, ContractError> {
    let mut parser = StrictJsonParser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ContractError::Jcs(format!(
            "trailing JSON input at byte offset {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn err(&self, msg: impl std::fmt::Display) -> ContractError {
        ContractError::Jcs(format!(
            "strict JSON parse error at byte {}: {msg}",
            self.pos
        ))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, ContractError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err(format!(
                "JSON nesting depth exceeds limit ({MAX_JSON_DEPTH})"
            )));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.err("unexpected end of JSON input"))?;
        match b {
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(Value::Null)
                } else {
                    Err(self.err("expected 'null'"))
                }
            }
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(Value::Bool(true))
                } else {
                    Err(self.err("expected 'true'"))
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(Value::Bool(false))
                } else {
                    Err(self.err("expected 'false'"))
                }
            }
            b'"' => self.parse_string().map(Value::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, ContractError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let mut val: u32 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, ContractError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.src[chunk_start..self.pos]);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(self.err(format!("unescaped control character 0x{b:02x} in string")));
            }
            if b == b'\\' {
                out.push_str(&self.src[chunk_start..self.pos]);
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(self.err("lone leading UTF-16 surrogate in \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(
                                    self.err("invalid trailing UTF-16 surrogate in \\u escape")
                                );
                            }
                            let cp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(cp).ok_or_else(|| {
                                self.err("invalid Unicode scalar from surrogate pair")
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.err("lone trailing UTF-16 surrogate in \\u escape"));
                        } else {
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid Unicode scalar in \\u escape"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid JSON string escape")),
                }
                chunk_start = self.pos;
                continue;
            }
            self.pos += 1;
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<Value, ContractError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in JSON number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = &self.src[start..self.pos];
        if !is_float {
            if raw.starts_with('-') {
                if let Ok(i) = raw.parse::<i64>() {
                    return Ok(Value::Number(i.into()));
                }
            } else if let Ok(u) = raw.parse::<u64>() {
                return Ok(Value::Number(u.into()));
            }
        }

        let f: f64 = raw
            .parse()
            .map_err(|_| self.err("failed to parse JSON float"))?;
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| self.err("non-finite JSON number"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, ContractError> {
        self.pos += 1; // consume '['
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(out));
        }
        loop {
            out.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(out));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, ContractError> {
        self.pos += 1; // consume '{'
        self.skip_ws();
        let mut out = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if out.contains_key(&key) {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            out.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(out));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

/// Serialize a `serde_json::Value` to canonical RFC 8785 JSON bytes.
pub fn to_canonical_json(value: &Value) -> Result<String, ContractError> {
    let mut out = String::new();
    write_value(value, &mut out, false)?;
    Ok(out)
}

/// Strictly serialize a `serde_json::Value` to canonical RFC 8785 JSON bytes, rejecting
/// integers (and integer-valued floats) outside the IEEE-754 safe range `±(2^53 - 1)`.
pub fn canonicalize_strict(value: &Value) -> Result<String, ContractError> {
    let mut out = String::new();
    write_value(value, &mut out, true)?;
    Ok(out)
}

/// Compute lowercase hex SHA-256 of the RFC 8785 canonical JSON representation.
pub fn canonical_sha256(value: &Value) -> Result<String, ContractError> {
    let jcs = to_canonical_json(value)?;
    Ok(sha256_hex(jcs.as_bytes()))
}

/// Strictly compute lowercase hex SHA-256 of RFC 8785 canonical JSON, rejecting integers
/// outside the IEEE-754 safe range `±(2^53 - 1)`.
pub fn canonical_sha256_strict(value: &Value) -> Result<String, ContractError> {
    let jcs = canonicalize_strict(value)?;
    Ok(sha256_hex(jcs.as_bytes()))
}

fn write_value(value: &Value, out: &mut String, strict_ints: bool) -> Result<(), ContractError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(n, out, strict_ints)?,
        Value::String(s) => write_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out, strict_ints)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort object keys by UTF-16 code unit sequence.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out, strict_ints)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn cmp_utf16_code_units(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ua), Some(ub)) if ua != ub => return ua.cmp(&ub),
            (Some(_), Some(_)) => continue,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(n: &Number, out: &mut String, strict_ints: bool) -> Result<(), ContractError> {
    if let Some(i) = n.as_i64() {
        if strict_ints && !(IEEE754_MIN_SAFE_INT..=IEEE754_MAX_SAFE_INT).contains(&i) {
            return Err(ContractError::Jcs(format!(
                "integer {i} outside IEEE-754 safe range ±(2^53 - 1); encode large integers, nanos, and digests as strings"
            )));
        }
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        if strict_ints && u > IEEE754_MAX_SAFE_INT as u64 {
            return Err(ContractError::Jcs(format!(
                "unsigned integer {u} outside IEEE-754 safe range ±(2^53 - 1); encode large integers, nanos, and digests as strings"
            )));
        }
        let _ = write!(out, "{u}");
        return Ok(());
    }
    let f = n
        .as_f64()
        .ok_or_else(|| ContractError::Jcs("invalid JSON number".into()))?;
    if !f.is_finite() {
        return Err(ContractError::Jcs("non-finite JSON number".into()));
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    // Check if float represents an exact integer within safe JS range.
    if f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
        let _ = write!(out, "{}", f as i64);
        return Ok(());
    }
    if strict_ints && f.fract() == 0.0 && f.abs() >= 9_007_199_254_740_992.0 {
        return Err(ContractError::Jcs(format!(
            "integer-valued JSON number {f} outside IEEE-754 safe range ±(2^53 - 1); encode large integers, nanos, and digests as strings"
        )));
    }
    write_es6_float(f, out);
    Ok(())
}

/// Fixed-capacity stack big unsigned integer (`18 * 64 = 1152` bits), sufficient for
/// exact Dragon4 formatting of every finite IEEE-754 binary64 float without heap
/// allocation or `unsafe`.
#[derive(Clone, Copy)]
struct BigU {
    limbs: [u64; 18],
    len: usize,
}

impl BigU {
    const ZERO: Self = Self {
        limbs: [0; 18],
        len: 0,
    };

    fn from_u64(v: u64) -> Self {
        let mut out = Self::ZERO;
        if v != 0 {
            out.limbs[0] = v;
            out.len = 1;
        }
        out
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match self.len.cmp(&other.len) {
            std::cmp::Ordering::Equal => {
                for i in (0..self.len).rev() {
                    match self.limbs[i].cmp(&other.limbs[i]) {
                        std::cmp::Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                std::cmp::Ordering::Equal
            }
            ord => ord,
        }
    }

    fn add(&self, other: &Self) -> Self {
        let max_len = self.len.max(other.len);
        let mut out = Self::ZERO;
        let mut carry: u128 = 0;
        for i in 0..max_len {
            let a = if i < self.len {
                self.limbs[i] as u128
            } else {
                0
            };
            let b = if i < other.len {
                other.limbs[i] as u128
            } else {
                0
            };
            let sum = a + b + carry;
            out.limbs[i] = sum as u64;
            carry = sum >> 64;
        }
        out.len = max_len;
        if carry != 0 {
            out.limbs[out.len] = carry as u64;
            out.len += 1;
        }
        out
    }

    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow: i128 = 0;
        for i in 0..self.len {
            let a = self.limbs[i] as i128;
            let b = if i < rhs.len { rhs.limbs[i] as i128 } else { 0 };
            let diff = a - b - borrow;
            if diff < 0 {
                self.limbs[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                self.limbs[i] = diff as u64;
                borrow = 0;
            }
        }
        while self.len > 0 && self.limbs[self.len - 1] == 0 {
            self.len -= 1;
        }
    }

    fn shl(&mut self, bits: u32) {
        if self.len == 0 || bits == 0 {
            return;
        }
        let word_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        if bit_shift == 0 {
            for i in (0..self.len).rev() {
                self.limbs[i + word_shift] = self.limbs[i];
            }
            for limb in &mut self.limbs[..word_shift] {
                *limb = 0;
            }
            self.len += word_shift;
        } else {
            let mut carry: u64 = 0;
            for i in (0..self.len).rev() {
                let w = self.limbs[i];
                let hi = w >> (64 - bit_shift);
                if i + 1 == self.len {
                    carry = hi;
                } else {
                    self.limbs[i + word_shift + 1] |= hi;
                }
                self.limbs[i + word_shift] = w << bit_shift;
            }
            for limb in &mut self.limbs[..word_shift] {
                *limb = 0;
            }
            self.len += word_shift;
            if carry != 0 {
                self.limbs[self.len] = carry;
                self.len += 1;
            }
        }
    }

    fn mul_u64(&mut self, rhs: u64) {
        if rhs == 0 || self.len == 0 {
            self.len = 0;
            return;
        }
        let mut carry: u128 = 0;
        for i in 0..self.len {
            let prod = (self.limbs[i] as u128) * (rhs as u128) + carry;
            self.limbs[i] = prod as u64;
            carry = prod >> 64;
        }
        if carry != 0 {
            self.limbs[self.len] = carry as u64;
            self.len += 1;
        }
    }

    fn mul_pow5(&mut self, mut exp: u32) {
        const POW5_27: u64 = 7_450_580_596_923_828_125;
        while exp >= 27 {
            self.mul_u64(POW5_27);
            exp -= 27;
        }
        if exp > 0 {
            self.mul_u64(5u64.pow(exp));
        }
    }
}

/// Format a non-zero finite `f64` identically to ES2015 `Number.prototype.toString` /
/// RFC 8785 §3.2.2.3 (shortest decimal roundtrip, closest to value, exact ties to even
/// least-significant decimal digit).
fn write_es6_float(f: f64, out: &mut String) {
    if f < 0.0 {
        out.push('-');
    }
    let abs = f.abs();
    let bits = abs.to_bits();
    let biased_exp = (bits >> 52) as i32;
    let mant = bits & ((1u64 << 52) - 1);

    let (e2, m, lower_closer) = if biased_exp == 0 {
        (-1074i32, mant, false)
    } else {
        (
            biased_exp - 1023 - 52,
            (1u64 << 52) | mant,
            mant == 0 && biased_exp > 1,
        )
    };
    let inclusive = (m & 1) == 0;
    let shift: u32 = if lower_closer { 2 } else { 1 };

    let mut n = (abs.log10().floor() as i32) + 1;
    let e = e2 - (shift as i32);
    let p2 = e - n;
    let p5 = -n;

    let mut r = BigU::from_u64(m << shift);
    let mut m_plus = BigU::from_u64(1u64 << (shift - 1));
    let mut m_minus = BigU::from_u64(1);
    let mut scale = BigU::from_u64(1);

    if p2 >= 0 {
        let s = p2 as u32;
        r.shl(s);
        m_plus.shl(s);
        m_minus.shl(s);
    } else {
        scale.shl((-p2) as u32);
    }
    if p5 >= 0 {
        let p = p5 as u32;
        r.mul_pow5(p);
        m_plus.mul_pow5(p);
        m_minus.mul_pow5(p);
    } else {
        scale.mul_pow5((-p5) as u32);
    }

    loop {
        let upper = r.add(&m_plus);
        let cmp = upper.cmp(&scale);
        let bump = if inclusive {
            cmp != std::cmp::Ordering::Less
        } else {
            cmp == std::cmp::Ordering::Greater
        };
        if !bump {
            break;
        }
        scale.mul_u64(10);
        n += 1;
    }

    loop {
        let mut upper10 = r.add(&m_plus);
        upper10.mul_u64(10);
        let cmp = upper10.cmp(&scale);
        let shrink = if inclusive {
            cmp == std::cmp::Ordering::Less
        } else {
            cmp != std::cmp::Ordering::Greater
        };
        if !shrink {
            break;
        }
        r.mul_u64(10);
        m_plus.mul_u64(10);
        m_minus.mul_u64(10);
        n -= 1;
    }

    let mut digits = [0u8; 32];
    let mut len = 0usize;
    loop {
        r.mul_u64(10);
        m_plus.mul_u64(10);
        m_minus.mul_u64(10);

        let mut q: u8 = 0;
        while r.cmp(&scale) != std::cmp::Ordering::Less {
            r.sub_assign(&scale);
            q += 1;
        }
        debug_assert!(q < 10);

        let low = if inclusive {
            r.cmp(&m_minus) != std::cmp::Ordering::Greater
        } else {
            r.cmp(&m_minus) == std::cmp::Ordering::Less
        };
        let upper = r.add(&m_plus);
        let high = if inclusive {
            upper.cmp(&scale) != std::cmp::Ordering::Less
        } else {
            upper.cmp(&scale) == std::cmp::Ordering::Greater
        };

        match (low, high) {
            (false, false) => {
                digits[len] = b'0' + q;
                len += 1;
            }
            (true, false) => {
                digits[len] = b'0' + q;
                len += 1;
                break;
            }
            (false, true) => {
                debug_assert!(q < 9);
                digits[len] = b'0' + q + 1;
                len += 1;
                break;
            }
            (true, true) => {
                let mut two_r = r;
                two_r.shl(1);
                let chosen = match two_r.cmp(&scale) {
                    std::cmp::Ordering::Less => q,
                    std::cmp::Ordering::Greater => {
                        debug_assert!(q < 9);
                        q + 1
                    }
                    // ECMA-262 §7.1.12.1 step 5: exact midpoint ties break to even decimal digit.
                    std::cmp::Ordering::Equal => {
                        if q % 2 == 0 {
                            q
                        } else {
                            debug_assert!(q < 9);
                            q + 1
                        }
                    }
                };
                digits[len] = b'0' + chosen;
                len += 1;
                break;
            }
        }
    }

    let k = len as i32;
    if k <= n && n <= 21 {
        for &d in &digits[..len] {
            out.push(d as char);
        }
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        for &d in &digits[..split] {
            out.push(d as char);
        }
        out.push('.');
        for &d in &digits[split..len] {
            out.push(d as char);
        }
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        for &d in &digits[..len] {
            out.push(d as char);
        }
    } else {
        let exp = n - 1;
        out.push(digits[0] as char);
        if len > 1 {
            out.push('.');
            for &d in &digits[1..len] {
                out.push(d as char);
            }
        }
        out.push('e');
        if exp >= 0 {
            let _ = write!(out, "+{exp}");
        } else {
            let _ = write!(out, "{exp}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_strips_whitespace() {
        let v = json!({ "b": 1, "a": { "z": true, "c": [3, 2, 1] } });
        assert_eq!(
            to_canonical_json(&v).unwrap(),
            r#"{"a":{"c":[3,2,1],"z":true},"b":1}"#
        );
    }

    #[test]
    fn escapes_control_chars() {
        let v = json!({ "k": "a\nb\t\"c\\d\u{0001}" });
        assert_eq!(
            to_canonical_json(&v).unwrap(),
            r#"{"k":"a\nb\t\"c\\d\u0001"}"#
        );
    }

    #[test]
    fn utf16_key_ordering() {
        // UTF-16 code unit order:
        // "" < "a" < "ab" < U+D7FF < U+10000 (0xD800 0xDC00) < U+1F600 (0xD83D 0xDE00) < U+E000 < U+FB33
        let v = json!({
            "\u{fb33}": 7,
            "\u{e000}": 6,
            "\u{1f600}": 5,
            "\u{10000}": 4,
            "\u{d7ff}": 3,
            "ab": 2,
            "a": 1,
            "": 0
        });
        let s = to_canonical_json(&v).unwrap();
        let expected_order = [
            "\"\":0",
            "\"a\":1",
            "\"ab\":2",
            "\"\u{d7ff}\":3",
            "\"\u{10000}\":4",
            "\"\u{1f600}\":5",
            "\"\u{e000}\":6",
            "\"\u{fb33}\":7",
        ];
        let mut prev = 0;
        for pat in expected_order {
            let pos = s.find(pat).expect(pat);
            assert!(pos >= prev, "expected {pat} after offset {prev} in {s}");
            prev = pos + pat.len();
        }
    }

    #[test]
    fn negative_zero_becomes_zero() {
        let v = json!(-0.0);
        assert_eq!(to_canonical_json(&v).unwrap(), "0");
    }

    #[test]
    fn rfc8785_float_vectors_and_non_finite_rejection() {
        let below_1e_6 = f64::from_bits(1e-6_f64.to_bits() - 1);
        let below_1e21 = f64::from_bits(1e21_f64.to_bits() - 1);
        let cases: &[(f64, &str)] = &[
            (-0.0, "0"),
            (0.0, "0"),
            (1.0, "1"),
            (-5.0, "-5"),
            (1e-5, "0.00001"),
            (1e-6, "0.000001"),
            (below_1e_6, "9.999999999999997e-7"),
            (1e-7, "1e-7"),
            (-1e-7, "-1e-7"),
            (1e15, "1000000000000000"),
            (1e16, "10000000000000000"),
            (1e20, "100000000000000000000"),
            (below_1e21, "999999999999999900000"),
            (1e21, "1e+21"),
            (-1e21, "-1e+21"),
            (0.30000000000000004, "0.30000000000000004"),
            (0.1 + 0.2, "0.30000000000000004"),
            (IEEE754_MAX_SAFE_INT as f64, "9007199254740991"),
            (IEEE754_MIN_SAFE_INT as f64, "-9007199254740991"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (3.33333333e3, "3333.33333"),
            (3.33333333e-8, "3.33333333e-8"),
            // Exact decimal midpoint ties must break to even least-significant decimal digit (ECMA-262 §7.1.12.1 step 5).
            (f64::from_bits(0xc3093b6e37e9d2e2), "-887777373534812.2"),
            (f64::from_bits(0x43093b6e37e9d2e2), "887777373534812.2"),
            (f64::from_bits(0xc310d2a2070077c1), "-1183798242844144.2"),
            (f64::from_bits(0x4310d2a2070077c1), "1183798242844144.2"),
            (f64::from_bits(0xc31db215d7d0dc99), "-2089645302363942.2"),
            (f64::from_bits(0x431db215d7d0dc99), "2089645302363942.2"),
            (9.999999999999998, "9.999999999999998"),
            (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
        ];
        for &(val, expected) in cases {
            let num = Number::from_f64(val).unwrap();
            assert_eq!(
                to_canonical_json(&Value::Number(num)).unwrap(),
                expected,
                "to_canonical_json mismatch for {val:?}"
            );
        }

        // Strict canonicalizer rejects integer-valued floats >= 2^53 (like 1e20 / 1e21)
        // while matching all safe-integer / fractional floats.
        for &(val, expected) in cases {
            if val.fract() == 0.0 && val.abs() >= 9_007_199_254_740_992.0 {
                assert!(
                    canonicalize_strict(&Value::Number(Number::from_f64(val).unwrap())).is_err(),
                    "expected strict rejection for {val:?}"
                );
            } else {
                assert_eq!(
                    canonicalize_strict(&Value::Number(Number::from_f64(val).unwrap())).unwrap(),
                    expected,
                    "canonicalize_strict mismatch for {val:?}"
                );
            }
        }

        // Non-finite numbers and lone UTF-16 surrogates are rejected fail-closed.
        assert!(Number::from_f64(f64::NAN).is_none());
        assert!(Number::from_f64(f64::INFINITY).is_none());
        assert!(Number::from_f64(f64::NEG_INFINITY).is_none());
        assert!(parse_json_strict_no_dup_keys("NaN").is_err());
        assert!(parse_json_strict_no_dup_keys("Infinity").is_err());
        assert!(parse_json_strict_no_dup_keys("-Infinity").is_err());
        assert!(parse_json_strict_no_dup_keys(r#""\uD800""#).is_err());
    }

    #[test]
    fn strict_parser_rejects_duplicate_keys_top_level_and_nested() {
        assert!(parse_json_strict_no_dup_keys(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json_strict_no_dup_keys(r#"{"a":1,"\u0061":2}"#).is_err());
        assert!(parse_json_strict_no_dup_keys(r#"{"outer":{"x":1,"x":2}}"#).is_err());
        assert!(parse_json_strict_no_dup_keys(r#"{"arr":[{"k":true,"k":false}]}"#).is_err());
        assert!(parse_json_strict_no_dup_keys(r#"{"a":1} trailing"#).is_err());

        let parsed = parse_json_strict_no_dup_keys(r#"{"a":{"b":1},"c":[{"b":2}]}"#).unwrap();
        assert_eq!(
            canonicalize_strict(&parsed).unwrap(),
            r#"{"a":{"b":1},"c":[{"b":2}]}"#
        );
    }

    #[test]
    fn strict_canonicalize_rejects_unsafe_integers() {
        assert_eq!(
            canonicalize_strict(&json!(IEEE754_MAX_SAFE_INT)).unwrap(),
            "9007199254740991"
        );
        assert_eq!(
            canonicalize_strict(&json!(IEEE754_MIN_SAFE_INT)).unwrap(),
            "-9007199254740991"
        );
        // 2^53 and -(2^53)
        assert!(canonicalize_strict(&json!(9_007_199_254_740_992_u64)).is_err());
        assert!(canonicalize_strict(&json!(-9_007_199_254_740_992_i64)).is_err());
        assert!(canonicalize_strict(&json!(i64::MAX)).is_err());
        assert!(canonicalize_strict(&json!(i64::MIN)).is_err());
        assert!(canonicalize_strict(&json!(u64::MAX)).is_err());
        assert!(canonical_sha256_strict(&json!({"n": u64::MAX})).is_err());
        // Beyond u64::MAX (parsed by serde_json as float with fract() == 0.0)
        let huge = parse_json_strict_no_dup_keys(r#"{"big":18446744073709551616}"#).unwrap();
        assert!(canonicalize_strict(&huge).is_err());
        // Safe non-integer float and string-encoded big integer still succeed.
        let ok =
            parse_json_strict_no_dup_keys(r#"{"big":"18446744073709551616","p":0.25}"#).unwrap();
        assert_eq!(canonical_sha256_strict(&ok).unwrap().len(), 64);
        // Compat serializer preserves existing behavior for u64::MAX.
        assert_eq!(
            to_canonical_json(&json!(u64::MAX)).unwrap(),
            u64::MAX.to_string()
        );
    }
}
