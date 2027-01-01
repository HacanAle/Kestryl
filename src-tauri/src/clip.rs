//! Clipboard guard: catches "clipper" malware, which watches the clipboard and swaps a
//! copied crypto-wallet address or bank account number (IBAN) for the attacker's own, so
//! the payment you paste goes to them. Microsoft reported one in 2026 (CryptoBandits) that
//! checks the clipboard every 500 ms and makes its address look like the copied one.
//!
//! How: Windows tells Kestryl about every clipboard change (AddClipboardFormatListener).
//! Kestryl only looks at short text and only asks "is this a wallet address or IBAN?".
//! It keeps nothing but a fingerprint and a masked form ("bc1qxy…f4kq") for 3 seconds, and
//! skips anything a password manager marks as private. Two signals raise an alert:
//! - swap: an address was copied and, within 3 s, a different address of the same kind
//!   replaced it, put there by another program;
//! - background: an address was put on the clipboard by an unsigned or risky program that
//!   was not the window you were using.

use crate::engine::{lock, Shared};
use crate::util::*;

/// The words for a `kind` code ("Bitcoin address"); the code itself if rules.json lacks it.
pub fn label(code: &str) -> &str {
    crate::detect::rules().clip_labels.get(code).map(|s| s.as_str()).unwrap_or(code)
}

/// What kind of payment detail a piece of text is, if any, as a short code ("btc", "iban"...);
/// `label` gives its words. The words live in rules.json: wallet names next to clipboard
/// calls as plain text are what antivirus reads as a "clipper".
pub fn kind(s: &str) -> Option<&'static str> {
    let t = s.trim();
    if t.is_empty() || t.len() > 120 {
        return None;
    }
    const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const BECH: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let b58 = |x: &str| !x.is_empty() && x.chars().all(|c| B58.contains(c));
    let len = t.chars().count();
    let lower = t.to_ascii_lowercase();
    if let Some(h) = t.strip_prefix("0x") {
        if h.len() == 40 && h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("eth");
        }
    }
    // Nano (XNO): "nano_" (or the older "xrb_") and 60 characters of Nano's own base32
    // alphabet (no 0, 2, l or v), the first one 1 or 3. Always lowercase.
    const NANO32: &str = "13456789abcdefghijkmnopqrstuwxyz";
    if let Some(rest) = t.strip_prefix("nano_").or_else(|| t.strip_prefix("xrb_")) {
        if rest.len() == 60 && matches!(rest.as_bytes()[0], b'1' | b'3') && rest.chars().all(|c| NANO32.contains(c)) {
            return Some("xno");
        }
    }
    for (pre, name) in [("bc1", "btc"), ("ltc1", "ltc")] {
        if let Some(rest) = lower.strip_prefix(pre) {
            if (t == lower || t == t.to_ascii_uppercase()) && (11..=71).contains(&rest.len()) && rest.chars().all(|c| BECH.contains(c)) {
                return Some(name);
            }
        }
    }
    if t.contains(char::is_whitespace) {
        // IBANs are often written in groups of four.
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        return if iban_ok(&compact) { Some("iban") } else { None };
    }
    if iban_ok(t) {
        return Some("iban");
    }
    if (t.starts_with("EQ") || t.starts_with("UQ")) && len == 48 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Some("ton");
    }
    if !b58(t) {
        return None;
    }
    // Base58 alphabets: the first character tells the coin.
    let first = t.chars().next().unwrap_or(' ');
    match (first, len) {
        ('1' | '3', 26..=35) => Some("btc"),
        ('T', 34) => Some("trx"),
        ('D', 34) => Some("doge"),
        ('L' | 'M', 26..=34) => Some("ltc"),
        ('r', 25..=35) => Some("xrp"),
        ('4' | '8', 95 | 106) => Some("xmr"),
        // Solana: any 32-44 character base58 string with both cases and digits.
        (_, 32..=44) if t.chars().any(|c| c.is_ascii_digit()) && t.chars().any(|c| c.is_ascii_uppercase()) && t.chars().any(|c| c.is_ascii_lowercase()) => {
            Some("sol")
        }
        _ => None,
    }
}

/// IBAN: country letters, check digits, 11-30 letters/digits, and the mod-97 check.
fn iban_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if !(15..=34).contains(&b.len()) || !b[..2].iter().all(u8::is_ascii_uppercase) || !b[2..4].iter().all(u8::is_ascii_digit) {
        return false;
    }
    if !b[4..].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return false;
    }
    let mut r: u64 = 0;
    for &c in b[4..].iter().chain(&b[..4]) {
        let v = if c.is_ascii_digit() { (c - b'0') as u64 } else { (c - b'A' + 10) as u64 };
        r = if v >= 10 { (r * 100 + v) % 97 } else { (r * 10 + v) % 97 };
    }
    r == 1
}

/// The form two copies of the same detail share: an IBAN with or without its spaces, and an
/// address whose letters' case does not matter (0x… and bc1…) are one and the same, not a swap.
/// So are a Nano address's two prefixes: xrb_… and nano_… with the same rest are one account.
fn same_form(s: &str, kind: &str) -> String {
    let t: String = s.trim().chars().filter(|c| !c.is_whitespace()).collect();
    if kind == "xno" {
        if let Some(rest) = t.strip_prefix("xrb_") {
            return format!("nano_{rest}");
        }
    }
    let no_case = kind == "eth" || kind == "iban" || t.to_ascii_lowercase().starts_with("bc1") || t.to_ascii_lowercase().starts_with("ltc1");
    if no_case { t.to_ascii_lowercase() } else { t }
}

/// "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" -> "bc1qxy…0wlh".
pub fn mask(s: &str) -> String {
    let t: String = s.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let n = t.chars().count();
    if n <= 12 {
        return t;
    }
    let head: String = t.chars().take(6).collect();
    let tail: String = t.chars().skip(n - 4).collect();
    format!("{head}…{tail}")
}

/// One clipboard change that held a payment detail.
#[derive(Clone, Debug)]
pub struct Seen {
    pub t: u64,
    pub kind: &'static str,
    pub hash: u64,
    pub masked: String,
    /// Program that put it there (0 = it did not say), and its file.
    pub owner: u32,
    pub owner_exe: String,
    /// Program whose window you were using at that moment.
    pub fg: u32,
}

/// Windows programs that legitimately put other programs' text on the clipboard.
pub fn relay_tool(name: &str) -> bool {
    matches!(
        name,
        "rdpclip.exe" | "textinputhost.exe" | "explorer.exe" | "applicationframehost.exe" | "vmtoolsd.exe" | "vboxtray.exe"
            | "ditto.exe" | "clipclip.exe" | "keepass.exe" | "keepassxc.exe" | "1password.exe" | "bitwarden.exe" | "anydesk.exe"
            | "teamviewer.exe" | "parsecd.exe" | "phoneexperiencehost.exe" | "msrdc.exe" | "mstsc.exe"
    )
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::OnceLock;
    use windows::core::w;
    use windows::Win32::Foundation::{HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, GetClipboardData, GetClipboardOwner, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, RegisterClassW, HWND_MESSAGE, MSG,
        WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLIPBOARDUPDATE, WNDCLASSW,
    };

    static ENG: OnceLock<Shared> = OnceLock::new();
    const CF_UNICODETEXT: u32 = 13;

    fn pid_of(h: HWND) -> u32 {
        if h.0.is_null() {
            return 0;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
        pid
    }

    /// The clipboard's text if it is short and not marked private; (text, owner pid).
    fn read() -> Option<(String, u32)> {
        unsafe {
            IsClipboardFormatAvailable(CF_UNICODETEXT).ok()?;
            // Password managers add this format to say "don't look"; respected.
            let private = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
            if private != 0 && IsClipboardFormatAvailable(private).is_ok() {
                return None;
            }
            let owner = GetClipboardOwner().map(pid_of).unwrap_or(0);
            // Another program may hold the clipboard for a moment.
            let mut opened = false;
            for _ in 0..5 {
                if OpenClipboard(None).is_ok() {
                    opened = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            if !opened {
                return None;
            }
            let text = (|| {
                let h = GetClipboardData(CF_UNICODETEXT).ok()?;
                let g = HGLOBAL(h.0);
                let size = GlobalSize(g);
                if size == 0 || size > 512 {
                    return None; // longer than any address: not read at all
                }
                let p = GlobalLock(g) as *const u16;
                if p.is_null() {
                    return None;
                }
                let n = size / 2;
                let slice = std::slice::from_raw_parts(p, n);
                let end = slice.iter().position(|&c| c == 0).unwrap_or(n);
                let s = String::from_utf16_lossy(&slice[..end]);
                let _ = GlobalUnlock(g);
                Some(s)
            })();
            let _ = CloseClipboard();
            text.map(|t| (t, owner))
        }
    }

    unsafe extern "system" fn wndproc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if msg == WM_CLIPBOARDUPDATE {
            let fg = pid_of(GetForegroundWindow());
            if let (Some(eng), Some((text, owner))) = (ENG.get(), read()) {
                if let Some(k) = kind(&text) {
                    let s = Seen { t: now_ms(), kind: k, hash: fnv(&same_form(&text, k)), masked: mask(&text), owner, owner_exe: exe_of_pid(owner), fg };
                    lock(eng).on_clipboard(s);
                }
            }
            return LRESULT(0);
        }
        DefWindowProcW(h, msg, wp, lp)
    }

    /// Runs on its own thread for as long as Kestryl runs.
    pub fn listen(eng: Shared) -> Result<(), String> {
        let _ = ENG.set(eng);
        unsafe {
            let hinst: HINSTANCE = GetModuleHandleW(None).map_err(|e| e.to_string())?.into();
            let class = w!("KestrylClipboardGuard");
            let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: hinst, lpszClassName: class, ..Default::default() };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, w!(""), WINDOW_STYLE(0), 0, 0, 0, 0, Some(HWND_MESSAGE), None, Some(hinst), None)
                .map_err(|e| e.to_string())?;
            AddClipboardFormatListener(hwnd).map_err(|e| e.to_string())?;
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::listen;
#[cfg(not(windows))]
pub fn listen(_eng: Shared) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_detail_written_another_way_is_no_swap() {
        assert_eq!(same_form("DE89 3704 0044 0532 0130 00", "iban"), same_form("DE89370400440532013000", "iban"));
        assert_eq!(same_form("BC1QXY2KGDYGJRSQTZQ2N0YRF2493P83KKFJHX0WLH", "btc"), same_form("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", "btc"));
        assert_ne!(same_form("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "btc"), same_form("1boatslrhtknngkdxeeobr76b53lettpyt", "btc"), "base58 case matters");
        assert_eq!(
            same_form("xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3", "xno"),
            same_form("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3", "xno"),
            "xrb_ and nano_ name the same Nano account"
        );
        assert_ne!(
            same_form("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3", "xno"),
            same_form("nano_1t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3", "xno")
        );
    }

    #[test]
    fn payment_details() {
        assert_eq!(kind("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"), Some("btc"));
        assert!(label("btc").starts_with("Bitcoin"), "{}", label("btc"));
        assert!(label("iban").contains("(IBAN)"), "{}", label("iban"));
        assert_eq!(label("new-coin"), "new-coin", "unknown code: shown as is");
        assert_eq!(kind("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), Some("btc"));
        assert_eq!(kind("0x71C7656EC7ab88b098defB751B7401B5f6d8976F"), Some("eth"));
        assert_eq!(kind("TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"), Some("trx"));
        assert_eq!(kind("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"), Some("xno"));
        assert_eq!(kind("xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"), Some("xno"));
        assert!(label("xno").starts_with("Nano"), "{}", label("xno"));
        assert_eq!(kind("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr"), None, "one character short");
        assert_eq!(kind("nano_2t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"), None, "must start with 1 or 3");
        assert_eq!(kind("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohl3"), None, "l is not in Nano's alphabet");
        assert_eq!(kind("NANO_3T6K35GI95XU6TERGT6P69CK76OGMITSA8MNIJTPXM9FKCM736XTONCUOHR3"), None, "Nano addresses are lowercase");
        assert_eq!(kind("DE89 3704 0044 0532 0130 00"), Some("iban"));
        assert_eq!(kind("GB82WEST12345698765432"), Some("iban"));
        assert_eq!(kind("GB82WEST12345698765433"), None, "IBAN with a wrong check digit");
        assert_eq!(kind("hello world"), None);
        assert_eq!(kind("https://example.com/path"), None);
        assert_eq!(kind("0x1234"), None);
        assert_eq!(kind("ThisIsJustAVeryLongCamelCaseWordWithoutDigits"), None);
        assert_eq!(mask("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"), "bc1qxy…0wlh");
        assert_eq!(mask("DE89 3704 0044 0532 0130 00"), "DE8937…3000");
        assert_eq!(mask("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"), "nano_3…ohr3");
    }
}
