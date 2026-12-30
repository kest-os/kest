//! Zero-dependency Wayland protocol XML parser and Rust spec generator.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

const PROTOCOL_FILES: &[&str] = &[
    "wayland.xml",
    "xdg-shell.xml",
    "linux-dmabuf-v1.xml",
    "fractional-scale-v1.xml",
    "xdg-decoration-v1.xml",
    "pointer-constraints-v1.xml",
    "text-input-v3.xml",
];

const ADVERTISED_GLOBALS: &[&str] = &[
    "wl_compositor",
    "wl_shm",
    "wl_seat",
    "wl_data_device_manager",
    "wl_output",
    "xdg_wm_base",
    "zwp_linux_dmabuf_v1",
    "wp_fractional_scale_manager_v1",
    "zxdg_decoration_manager_v1",
    "zwp_pointer_constraints_v1",
    "zwp_text_input_manager_v3",
];

type Attrs = Vec<(String, String)>;
// (name, arg_type, interface, allow_null)
type Arg = (String, String, Option<String>, bool);
// (name, since, is_destructor, args)
type Msg = (String, u32, bool, Vec<Arg>);
// (name, bitfield, entries)
type EnumDef = (String, bool, Vec<(String, u32)>);
// (name, version, requests, events, enums)
type Iface = (String, u32, Vec<Msg>, Vec<Msg>, Vec<EnumDef>);
// (name, interfaces)
type Proto = (String, Vec<Iface>);

enum Tok {
    Start(String, Attrs, bool),
    End(String),
}

fn take_while<'a>(src: &'a str, i: &mut usize, pred: impl Fn(u8) -> bool) -> &'a str {
    let s = *i;
    let b = src.as_bytes();
    while *i < b.len() && pred(b[*i]) {
        *i += 1;
    }
    &src[s..*i]
}

fn skip_ws(src: &str, i: &mut usize) {
    take_while(src, i, |c| c.is_ascii_whitespace());
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let (mut i, mut out) = (0usize, Vec::new());
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some((open, end)) = [("<!--", "-->"), ("<?", "?>")]
            .into_iter()
            .find(|(o, _)| src[i..].starts_with(o))
        {
            let pos = src[i + open.len()..].find(end).ok_or("unterminated tag")?;
            i += open.len() + pos + end.len();
            continue;
        }
        i += 1;
        if b.get(i) == Some(&b'/') {
            i += 1;
            let close = take_while(src, &mut i, |c| c != b'>').trim();
            if b.get(i) != Some(&b'>') || close.is_empty() {
                return Err("bad close tag".into());
            }
            out.push(Tok::End(close.into()));
            i += 1;
            continue;
        }
        skip_ws(src, &mut i);
        let name = take_while(src, &mut i, |c| {
            !c.is_ascii_whitespace() && c != b'>' && c != b'/'
        })
        .to_string();
        if name.is_empty() {
            return Err("empty open tag".into());
        }
        let (mut attrs, mut sc) = (Vec::new(), false);
        loop {
            skip_ws(src, &mut i);
            match *b.get(i).ok_or_else(|| format!("unterminated <{name}>"))? {
                b'/' if b.get(i + 1) == Some(&b'>') => {
                    i += 2;
                    sc = true;
                    break;
                }
                b'/' => return Err(format!("bad '/>' in <{name}>")),
                b'>' => {
                    i += 1;
                    break;
                }
                _ => {
                    let key = take_while(src, &mut i, |c| !c.is_ascii_whitespace() && c != b'=')
                        .to_string();
                    skip_ws(src, &mut i);
                    if b.get(i) != Some(&b'=') {
                        return Err(format!("expected '=' for {key}"));
                    }
                    i += 1;
                    skip_ws(src, &mut i);
                    let q = *b.get(i).ok_or("eof in attr")?;
                    if !matches!(q, b'"' | b'\'') {
                        return Err(format!("unquoted attr {key}"));
                    }
                    i += 1;
                    let val = take_while(src, &mut i, |c| c != q).to_string();
                    if b.get(i) != Some(&q) {
                        return Err(format!("unterminated attr {key}"));
                    }
                    i += 1;
                    attrs.push((key, val));
                }
            }
        }
        out.push(Tok::Start(name, attrs, sc));
    }
    Ok(out)
}

fn attr<'a>(a: &'a [(String, String)], k: &str) -> Option<&'a str> {
    a.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
}
fn req<'a>(a: &'a [(String, String)], k: &str) -> Result<&'a str, String> {
    attr(a, k).ok_or_else(|| format!("missing attr '{k}'"))
}
fn parse_u32(s: &str) -> Result<u32, String> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).map_err(|e| e.to_string()),
        None => s
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string()),
    }
}

fn push_msg(cur_if: &mut Option<Iface>, is_req: bool, m: Msg) -> Result<(), String> {
    let i = cur_if.as_mut().ok_or("no iface")?;
    if is_req { &mut i.2 } else { &mut i.3 }.push(m);
    Ok(())
}

fn parse_protocol(src: &str) -> Result<Proto, String> {
    let (mut stack, mut proto, mut ifaces): (Vec<String>, Option<String>, Vec<Iface>) =
        (Vec::new(), None, Vec::new());
    let (mut cur_if, mut cur_msg, mut cur_en): (
        Option<Iface>,
        Option<(bool, Msg)>,
        Option<EnumDef>,
    ) = (None, None, None);
    for tok in tokenize(src)? {
        match tok {
            Tok::Start(n, a, sc) => {
                let par = stack.last().map(String::as_str);
                match n.as_str() {
                    "protocol" if par.is_none() && proto.is_none() => {
                        proto = Some(req(&a, "name")?.into())
                    }
                    "interface" if par == Some("protocol") => {
                        let iface = (
                            req(&a, "name")?.into(),
                            parse_u32(req(&a, "version")?)?,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                        );
                        if sc {
                            ifaces.push(iface);
                        } else {
                            cur_if = Some(iface);
                        }
                    }
                    "request" | "event" if par == Some("interface") => {
                        let is_req = n == "request";
                        let m = (
                            req(&a, "name")?.into(),
                            attr(&a, "since").map_or(Ok(1), parse_u32)?,
                            attr(&a, "type") == Some("destructor"),
                            Vec::new(),
                        );
                        if sc {
                            push_msg(&mut cur_if, is_req, m)?;
                        } else {
                            cur_msg = Some((is_req, m));
                        }
                    }
                    "arg" if matches!(par, Some("request" | "event")) => {
                        let t = req(&a, "type")?;
                        if ![
                            "int", "uint", "fixed", "string", "object", "new_id", "array", "fd",
                        ]
                        .contains(&t)
                        {
                            return Err(format!("bad arg type {t}"));
                        }
                        cur_msg.as_mut().ok_or("no msg")?.1.3.push((
                            req(&a, "name")?.into(),
                            t.into(),
                            attr(&a, "interface").map(str::to_string),
                            attr(&a, "allow-null") == Some("true"),
                        ));
                    }
                    "enum" if par == Some("interface") => {
                        let e = (
                            req(&a, "name")?.into(),
                            attr(&a, "bitfield") == Some("true"),
                            Vec::new(),
                        );
                        if sc {
                            cur_if.as_mut().ok_or("no iface")?.4.push(e);
                        } else {
                            cur_en = Some(e);
                        }
                    }
                    "entry" if par == Some("enum") => {
                        cur_en
                            .as_mut()
                            .ok_or("no enum")?
                            .2
                            .push((req(&a, "name")?.into(), parse_u32(req(&a, "value")?)?));
                    }
                    "description" | "copyright" | "summary" => {}
                    _ => return Err(format!("unexpected <{n}> inside {par:?}")),
                }
                if !sc {
                    stack.push(n);
                }
            }
            Tok::End(n) => {
                let open = stack.pop().ok_or_else(|| format!("unexpected </{n}>"))?;
                if open != n {
                    return Err(format!("mismatched </{n}> != </{open}>"));
                }
                match n.as_str() {
                    "request" | "event" => {
                        let (is_req, m) = cur_msg.take().ok_or("unbalanced msg")?;
                        push_msg(&mut cur_if, is_req, m)?;
                    }
                    "enum" => cur_if
                        .as_mut()
                        .ok_or("no iface")?
                        .4
                        .push(cur_en.take().ok_or("unbalanced enum")?),
                    "interface" => ifaces.push(cur_if.take().ok_or("unbalanced iface")?),
                    _ => {}
                }
            }
        }
    }
    if !stack.is_empty() {
        return Err(format!("unclosed tags: {stack:?}"));
    }
    Ok((proto.ok_or("missing <protocol>")?, ifaces))
}

fn upper_id(raw: &str) -> String {
    let mut s = if raw.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        "V".into()
    } else {
        String::new()
    };
    for ch in raw.chars() {
        s.push(if ch.is_ascii_alphanumeric() {
            ch.to_ascii_uppercase()
        } else {
            '_'
        });
    }
    s
}

fn emit_msgs(out: &mut String, msgs: &[Msg]) {
    out.push_str("&[");
    for (op, (name, since, destr, args)) in msgs.iter().enumerate() {
        let fds = args.iter().filter(|a| a.1 == "fd").count();
        let _ = write!(
            out,
            "MessageSpec{{name:{name:?},opcode:{op},since:{since},fd_count:{fds},is_destructor:{destr},args:&["
        );
        for (an, at, ai, anull) in args {
            let v = match at.as_str() {
                "int" => "Int",
                "uint" => "Uint",
                "fixed" => "Fixed",
                "string" => "String",
                "object" => "Object",
                "new_id" => "NewId",
                "array" => "Array",
                _ => "Fd",
            };
            let iface = ai
                .as_deref()
                .map_or("None".into(), |s| format!("Some({s:?})"));
            let _ = write!(
                out,
                "ArgSpec{{name:{an:?},arg_type:ArgType::{v},interface:{iface},allow_null:{anull}}},"
            );
        }
        out.push_str("]},");
    }
    out.push(']');
}

fn generate(protocols: &[Proto]) -> String {
    let mut out = String::from(
        "// @generated by crates/kest-wayland/build.rs from protocols/*.xml.\n\
         #[allow(dead_code)]\n#[derive(Clone,Copy,Debug,PartialEq,Eq,Hash)]\n\
         pub enum ArgType{Int,Uint,Fixed,String,Object,NewId,Array,Fd}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct ArgSpec{pub name:&'static str,pub arg_type:ArgType,pub interface:Option<&'static str>,pub allow_null:bool}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct MessageSpec{pub name:&'static str,pub opcode:u16,pub since:u32,pub fd_count:u8,pub is_destructor:bool,pub args:&'static[ArgSpec]}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct EnumEntrySpec{pub name:&'static str,pub value:u32}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct EnumSpec{pub name:&'static str,pub bitfield:bool,pub entries:&'static[EnumEntrySpec]}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct InterfaceSpec{pub protocol:&'static str,pub name:&'static str,pub version:u32,pub requests:&'static[MessageSpec],pub events:&'static[MessageSpec],pub enums:&'static[EnumSpec]}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct ProtocolSpec{pub name:&'static str,pub interfaces:&'static[&'static str]}\n\
         #[derive(Clone,Copy,Debug,PartialEq,Eq)]\n\
         pub struct GlobalSpec{pub name:u32,pub interface:&'static str,pub version:u32}\n",
    );
    for (_, ifaces) in protocols {
        for (iname, ver, reqs, evts, enums) in ifaces {
            let m = iname.replace('-', "_");
            let _ = writeln!(
                out,
                "#[allow(dead_code)]\npub mod {m}{{pub const NAME:&str={iname:?};pub const VERSION:u32={ver};"
            );
            for (sub, list) in [("req", reqs), ("evt", evts)] {
                let _ = write!(out, "pub mod {sub}{{");
                for (op, msg) in list.iter().enumerate() {
                    let _ = write!(out, "pub const {}:u16={op};", upper_id(&msg.0));
                }
                out.push_str("}\n");
            }
            for (en, _, entries) in enums {
                let _ = write!(out, "pub mod {}{{", en.replace('-', "_"));
                for (k, v) in entries {
                    let _ = write!(out, "pub const {}:u32={v};", upper_id(k));
                }
                out.push_str("}\n");
            }
            out.push_str("}\n");
        }
    }
    out.push_str("pub const PROTOCOLS:&[ProtocolSpec]=&[\n");
    for (pname, ifaces) in protocols {
        let ifs: Vec<String> = ifaces.iter().map(|i| format!("{:?}", i.0)).collect();
        let _ = writeln!(
            out,
            "ProtocolSpec{{name:{pname:?},interfaces:&[{}]}},",
            ifs.join(",")
        );
    }
    out.push_str("];\npub const INTERFACES:&[InterfaceSpec]=&[\n");
    for (pname, ifaces) in protocols {
        for (iname, ver, reqs, evts, enums) in ifaces {
            let _ = write!(
                out,
                "InterfaceSpec{{protocol:{pname:?},name:{iname:?},version:{ver},requests:"
            );
            emit_msgs(&mut out, reqs);
            out.push_str(",events:");
            emit_msgs(&mut out, evts);
            out.push_str(",enums:&[");
            for (en, bf, entries) in enums {
                let _ = write!(out, "EnumSpec{{name:{en:?},bitfield:{bf},entries:&[");
                for (k, v) in entries {
                    let _ = write!(out, "EnumEntrySpec{{name:{k:?},value:{v}}},");
                }
                out.push_str("]},");
            }
            out.push_str("]},\n");
        }
    }
    out.push_str("];\npub const GLOBAL_INTERFACES:&[GlobalSpec]=&[\n");
    for (idx, g) in ADVERTISED_GLOBALS.iter().enumerate() {
        let v = protocols
            .iter()
            .flat_map(|p| p.1.iter())
            .find(|i| i.0 == *g)
            .expect("global")
            .1;
        let _ = writeln!(
            out,
            "GlobalSpec{{name:{},interface:{g:?},version:{v}}},",
            idx + 1
        );
    }
    out.push_str(
        "];\n\
         pub fn find_protocol(n:&str)->Option<&'static ProtocolSpec>{PROTOCOLS.iter().find(|p|p.name==n)}\n\
         pub fn find_interface(n:&str)->Option<&'static InterfaceSpec>{INTERFACES.iter().find(|i|i.name==n)}\n\
         pub fn find_request(i:&str,op:u16)->Option<&'static MessageSpec>{find_interface(i)?.requests.get(op as usize)}\n\
         pub fn find_event(i:&str,op:u16)->Option<&'static MessageSpec>{find_interface(i)?.events.get(op as usize)}\n\
         pub fn find_global(n:u32)->Option<&'static GlobalSpec>{GLOBAL_INTERFACES.iter().find(|g|g.name==n)}\n",
    );
    out
}

fn main() {
    println!("cargo:rerun-if-changed=protocols");
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let protos: Vec<Proto> = PROTOCOL_FILES
        .iter()
        .map(|f| {
            println!("cargo:rerun-if-changed=protocols/{f}");
            let src = fs::read_to_string(root.join("protocols").join(f)).expect("read xml");
            parse_protocol(&src).unwrap_or_else(|e| panic!("parse {f}: {e}"))
        })
        .collect();
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("generated_protocols.rs");
    fs::write(out, generate(&protos)).expect("write generated_protocols.rs");
}
