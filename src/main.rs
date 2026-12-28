#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use slint::ComponentHandle;
use slint::Model;
use std::cell::RefCell;
use std::rc::Rc;
slint::include_modules!();

fn resolve_db_path() -> String {
    if let Ok(p) = std::env::var("IHALE_DB_PATH") {
        return p;
    }
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        // Öncelik: Python uygulamasıyla aynı klasördeki (workspace kökü) veriler.db.
        // Bu, rust/ihale-gui içinden çalıştırınca eski/stale kopyayı seçmeyi önler.
        for anc in cwd.ancestors() {
            let p = anc.join("veriler.db");
            let marker = anc.join("ihale_takip_sistemi_v7.71.py");
            if p.exists() && marker.exists() {
                return p.to_string_lossy().to_string();
            }
        }
        candidates.push(cwd.join("veriler.db"));
        if let Some(p) = cwd.parent() {
            candidates.push(p.join("veriler.db"));
        }
        if let Some(p) = cwd.parent().and_then(|p| p.parent()) {
            candidates.push(p.join("veriler.db"));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("veriler.db"));
        }
    }
    candidates.push(std::path::PathBuf::from(
        "/home/halil/Masaüstü/ihl_tkp_rust-anything/veriler.db",
    ));
    for c in candidates {
        if c.exists() {
            return c.to_string_lossy().to_string();
        }
    }
    "veriler.db".to_string()
}

fn verify_password(password: &str, stored: &str) -> bool {
    if !stored.contains('$') {
        return password == stored;
    }
    let mut parts = stored.splitn(2, '$');
    let salt = match parts.next() {
        Some(s) => s,
        None => return false,
    };
    let hash = match parts.next() {
        Some(h) => h,
        None => return false,
    };
    let mut out = vec![0u8; hash.len() / 2];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt.as_bytes(), 100_000, &mut out);
    hex::encode(out) == hash
}

fn bval(v: Option<f64>) -> bool { v.unwrap_or(0.0) != 0.0 }

fn value_to_f64(v: rusqlite::types::Value) -> f64 {
    match v {
        rusqlite::types::Value::Real(f) => f,
        rusqlite::types::Value::Integer(i) => i as f64,
        rusqlite::types::Value::Text(s) => parse_money_to_f64(&s),
        _ => 0.0,
    }
}

fn value_to_string(v: rusqlite::types::Value) -> String {
    match v {
        rusqlite::types::Value::Text(s) => s,
        rusqlite::types::Value::Real(f) => f.to_string(),
        rusqlite::types::Value::Integer(i) => i.to_string(),
        _ => String::new(),
    }
}

fn tarih_durum(teslim: &str, tamamlandi: bool) -> String {
    if tamamlandi { return "tamam".to_string(); }
    if let Some(dd) = parse_date_days(teslim) {
        let diff = dd - today_days();
        if diff < 0 { return "gecikti".to_string(); }
        if diff <= 15 { return "yaklasiyor".to_string(); }
    }
    "normal".to_string()
}

#[derive(Clone)]
struct PresenceInfo {
    id: String,
    username: String,
    role: String,
    hostname: String,
    started: String,
}

static PRESENCE: std::sync::Mutex<Option<PresenceInfo>> = std::sync::Mutex::new(None);
const PRESENCE_TIMEOUT_SEC: i64 = 120;

fn presence_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "rust-gui".to_string())
}

fn presence_start(username: &str, role: &str) {
    presence_stop();
    let info = PresenceInfo {
        id: format!("{:016x}{:016x}", rand::random::<u64>(), rand::random::<u64>()),
        username: username.to_string(),
        role: role.to_string(),
        hostname: presence_hostname(),
        started: chrono::Local::now().format("%d.%m.%Y %H:%M:%S").to_string(),
    };
    let db_path = resolve_db_path();
    if let Ok(conn) = rusqlite::Connection::open(&db_path) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        let now = chrono::Utc::now().timestamp();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO active_sessions (session_id, username, role, hostname, started_at, last_seen_epoch) VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![info.id, info.username, info.role, info.hostname, info.started, now],
        );
        let _ = conn.execute(
            "DELETE FROM active_sessions WHERE last_seen_epoch < ?1",
            rusqlite::params![now - PRESENCE_TIMEOUT_SEC],
        );
    }
    if let Ok(mut guard) = PRESENCE.lock() {
        *guard = Some(info);
    }
}

fn presence_touch() {
    let info = match PRESENCE.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => None,
    };
    let Some(info) = info else { return; };
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let now = chrono::Utc::now().timestamp();
    let updated = conn
        .execute(
            "UPDATE active_sessions SET last_seen_epoch = ?1 WHERE session_id = ?2",
            rusqlite::params![now, info.id],
        )
        .unwrap_or(0);
    if updated == 0 {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO active_sessions (session_id, username, role, hostname, started_at, last_seen_epoch) VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![info.id, info.username, info.role, info.hostname, info.started, now],
        );
    }
    let _ = conn.execute(
        "DELETE FROM active_sessions WHERE last_seen_epoch < ?1",
        rusqlite::params![now - PRESENCE_TIMEOUT_SEC],
    );
}

fn presence_stop() {
    let info = match PRESENCE.lock() {
        Ok(mut guard) => guard.take(),
        Err(_) => None,
    };
    let Some(info) = info else { return; };
    let db_path = resolve_db_path();
    if let Ok(conn) = rusqlite::Connection::open(&db_path) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        let _ = conn.execute("DELETE FROM active_sessions WHERE session_id = ?1", rusqlite::params![info.id]);
    }
}

/// Python log_action paritesi: logs tablosuna timestamp/user/action/details yazar.
fn log_action(user: &str, action: &str, details: &str) {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let _ = conn.execute(
        "INSERT INTO logs (timestamp, user, action, details) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![ts, user, action, details],
    );
}

fn rowids_for_tender(ikn: &str, firma: &str) -> Vec<i64> {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return Vec::new(); };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let Ok(mut stmt) = conn.prepare("SELECT rowid FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2 ORDER BY rowid") else { return Vec::new(); };
    let out = match stmt.query_map(rusqlite::params![ikn, firma], |r| r.get::<_, i64>(0)) {
        Ok(rows) => rows.flatten().collect(),
        Err(_) => Vec::new(),
    };
    out
}

/// Tüm sekmesi çoklu seçim durumu. `selected` rowid'leri, `anchor` ise
/// Shift ile aralık seçiminin başladığı satırdır.
#[derive(Default)]
struct TumSelection {
    selected: Vec<i32>,
    anchor: i32,
}

/// Görünür (filtre/sıralama sonrası) satırların rowid'leri, tablo sırasıyla.
fn visible_tum_rowids(ui: &MainWindow) -> Vec<i32> {
    ui.get_rows().iter().map(|r| r.rowid).collect()
}

/// Seçili satırların rowid'leri, görünür tablo sırasıyla. Gizlenen seçimler
/// (filtre değişikliği vb.) işlemlere dahil edilmez.
fn ordered_tum_selected(ui: &MainWindow, sel: &TumSelection) -> Vec<i32> {
    ui.get_rows()
        .iter()
        .filter(|r| sel.selected.contains(&r.rowid))
        .map(|r| r.rowid)
        .collect()
}

/// Görünür olmayan seçimleri ve geçersiz anchor'ı temizler.
fn prune_tum_selection(sel: &mut TumSelection, rows: &[TenderRow]) {
    sel.selected.retain(|id| rows.iter().any(|r| r.rowid == *id));
    if sel.anchor != 0 && !rows.iter().any(|r| r.rowid == sel.anchor) {
        sel.anchor = 0;
    }
}

/// Seçim durumunu görünür satırlara işaretler (satır vurgusu için).
fn mark_tum_selection(sel: &TumSelection, rows: &mut [TenderRow]) {
    for r in rows {
        r.selected = sel.selected.contains(&r.rowid);
    }
}

/// Seçili satırlardaki benzersiz IKN + Firma grupları: (ikn, firma, ihale, parti sayısı).
/// Python `get_selected_ikn_firma_groups` paritesi.
fn selected_tender_groups(ui: &MainWindow, sel: &TumSelection) -> Vec<(String, String, String, usize)> {
    let mut groups: Vec<(String, String, String, usize)> = Vec::new();
    for r in ui.get_rows().iter() {
        if !sel.selected.contains(&r.rowid) {
            continue;
        }
        let ikn = r.ikn.to_string();
        let firma = r.firma.to_string();
        if ikn.trim().is_empty() && firma.trim().is_empty() {
            continue;
        }
        if !groups.iter().any(|g| g.0 == ikn && g.1 == firma) {
            let total = rowids_for_tender(&ikn, &firma).len();
            groups.push((ikn, firma, r.ihale.to_string(), total));
        }
    }
    groups.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
    groups
}

/// Bir IKN+Firma'nın tüm partilerini toplu düzenleme penceresinde açar.
fn open_bulk_edit_for_pair(
    ui: &MainWindow,
    ikn: &str,
    firma: &str,
    records_store: &Rc<RefCell<Vec<BulkRecord>>>,
) {
    let ids = rowids_for_tender(ikn, firma);
    if ids.is_empty() {
        ui.set_status("Düzenlenecek kayıt bulunamadı".into());
        return;
    }
    open_bulk_edit_with_rowids(ui, &ids, records_store);
}

/// Tüm kayıtları (veya WHERE koşuluna uyanları) Güncel kartlarının kullandığı
/// TenderRow yapısına dönüştürür. `where_sql` SELECT sorgusunun sonuna eklenir
/// (ör. ` WHERE substr(...)=?1 ORDER BY "IKN"`), `params` eşleşen parametrelerdir.
fn load_rows_where(where_sql: &str, params: &[&dyn rusqlite::ToSql]) -> Result<Vec<TenderRow>, String> {
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let sql = format!(
        "SELECT rowid, \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \"Parti No\", \"Parti Son Teslim Tarihi\", \"Parti Miktari\", \"Parti Tutari\", \"Teslim Ambari\", \"Fatura Kesildi\", \"Odeme Emri Hazirlandi\", \"Ambar teslimi gerceklesti\", \"Heyet Baskanina Haber Verildi\", \"Testler basladi\", \"Test sonuclari geldi\", \"Muayene - Kabul  Evragi imzada\", \"Kabul Yapildi\", \"Sozlesme Tarihi\", \"Aciklama\", \"SonGuncelleme\", \"Parti Teslim Suresi\", \"Testler Basladi Detay\", \"Test Sonuclari Geldi Detay\", \"Ihale Tarihi\", \"Ise Baslama Tarihi\", \"Malzeme Detayi\", \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \"Cari No\", \"Proje No\", \"Kart No\" FROM data{}",
        where_sql
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params, |r| {
            let rowid: i64 = r.get(0)?;
            let ikn = value_to_string(r.get::<_, rusqlite::types::Value>(1)?);
            let firma = value_to_string(r.get::<_, rusqlite::types::Value>(2)?);
            let ihale = value_to_string(r.get::<_, rusqlite::types::Value>(3)?);
            let parti = value_to_string(r.get::<_, rusqlite::types::Value>(4)?);
            let teslim_raw = value_to_string(r.get::<_, rusqlite::types::Value>(5)?);
            let miktar_raw = value_to_string(r.get::<_, rusqlite::types::Value>(6)?);
            let miktar_str = if miktar_raw.trim().is_empty() {
                String::new()
            } else {
                fmt_number(parse_money_to_f64(&miktar_raw))
            };
            let tutar = value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(7)?.unwrap_or(rusqlite::types::Value::Null));
            let ambar = value_to_string(r.get::<_, rusqlite::types::Value>(8)?);
            let fatura = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(9)?.unwrap_or(rusqlite::types::Value::Null))));
            let odeme = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(10)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_ambar = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(11)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_heyet = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(12)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_test_basladi = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(13)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_test_sonucu = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(14)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_kabul_imza = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(15)?.unwrap_or(rusqlite::types::Value::Null))));
            let s_kabul = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(16)?.unwrap_or(rusqlite::types::Value::Null))));
            let sozlesme_raw = value_to_string(r.get::<_, rusqlite::types::Value>(17)?);
            let aciklama = value_to_string(r.get::<_, rusqlite::types::Value>(18)?);
            let son_guncelleme = value_to_string(r.get::<_, rusqlite::types::Value>(19)?);
            let teslim_suresi = value_to_string(r.get::<_, rusqlite::types::Value>(20)?);
            let test_lab = value_to_string(r.get::<_, rusqlite::types::Value>(21)?);
            let test_sonuc_lab = value_to_string(r.get::<_, rusqlite::types::Value>(22)?);
            let ihale_tarihi_raw = value_to_string(r.get::<_, rusqlite::types::Value>(23)?);
            let ise_baslama_raw = value_to_string(r.get::<_, rusqlite::types::Value>(24)?);
            let malzeme = value_to_string(r.get::<_, rusqlite::types::Value>(25)?);
            let ihale_turu_raw = value_to_string(r.get::<_, rusqlite::types::Value>(26)?);
            let ihale_turu = if ihale_turu_raw.is_empty() { "-".to_string() } else { ihale_turu_raw };
            let ihale_usulu_raw = value_to_string(r.get::<_, rusqlite::types::Value>(27)?);
            let ihale_usulu = if ihale_usulu_raw.is_empty() { "-".to_string() } else { ihale_usulu_raw };
            let yak_maliyet_raw = value_to_string(r.get::<_, rusqlite::types::Value>(28)?);
            let yak_maliyet = display_yak_maliyet(&yak_maliyet_raw);
            let cari_no = format_int_no(&value_to_string(r.get::<_, rusqlite::types::Value>(29)?));
            let proje_no = format_int_no(&value_to_string(r.get::<_, rusqlite::types::Value>(30)?));
            let kart_no = format_int_no(&value_to_string(r.get::<_, rusqlite::types::Value>(31)?));
            let durum = if odeme { "Ödendi" } else if fatura { "Faturalandı" } else { "Bekliyor" };
            let td = tarih_durum(&teslim_raw, odeme);
            Ok(TenderRow {
                rowid: rowid as i32,
                selected: false,
                ikn: ikn.into(),
                firma: firma.into(),
                ihale: ihale.into(),
                parti_no: parti.into(),
                teslim: fmt_date(&teslim_raw).into(),
                miktar: miktar_str.into(),
                tutar: if tutar == 0.0 { String::new() } else { fmt_money(tutar) }.into(),
                durum: durum.into(),
                ambar: ambar.into(),
                s_ambar,
                s_heyet,
                s_test_basladi,
                s_test_sonucu,
                s_kabul_imza,
                s_kabul,
                s_fatura: fatura,
                s_odeme: odeme,
                sozlesme_tarihi: fmt_date(&sozlesme_raw).into(),
                aciklama: aciklama.into(),
                son_guncelleme: son_guncelleme.into(),
                teslim_suresi: teslim_suresi.into(),
                tarih_durum: td.into(),
                test_lab: test_lab.into(),
                test_sonuc_lab: test_sonuc_lab.into(),
                ihale_tarihi: ihale_tarihi_raw.chars().take(10).collect::<String>().into(),
                ise_baslama: ise_baslama_raw.chars().take(10).collect::<String>().into(),
                ihale_tarihi_tr: fmt_date(&ihale_tarihi_raw).into(),
                ise_baslama_tr: fmt_date(&ise_baslama_raw).into(),
                malzeme: malzeme.into(),
                ihale_turu: ihale_turu.into(),
                ihale_usulu: ihale_usulu.into(),
                yak_maliyet: yak_maliyet.into(),
                cari_no: cari_no.into(),
                proje_no: proje_no.into(),
                kart_no: kart_no.into(),
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// Python `str(float)` benzeri gösterim: tam sayı değerli float'lar "1000.0" olur.
fn py_float_str(f: f64) -> String {
    if f.is_finite() && f == f.trunc() {
        format!("{:.1}", f)
    } else {
        format!("{}", f)
    }
}

/// SQLite değerinin Python `str(...)` karşılığı (log eski/yeni karşılaştırması için).
fn sqlite_value_py_str(v: &rusqlite::types::Value) -> String {
    match v {
        rusqlite::types::Value::Null => "None".to_string(),
        rusqlite::types::Value::Integer(i) => i.to_string(),
        rusqlite::types::Value::Real(f) => py_float_str(*f),
        rusqlite::types::Value::Text(s) => s.clone(),
        rusqlite::types::Value::Blob(b) => String::from_utf8_lossy(b).to_string(),
    }
}

/// Toplu düzenleme UPDATE parametresi (metin / tam sayı / ondalık).
#[derive(Clone, Debug)]
enum BulkSqlVal {
    Text(String),
    Int(i64),
    Real(f64),
}

impl BulkSqlVal {
    fn py_str(&self) -> String {
        match self {
            BulkSqlVal::Text(s) => s.clone(),
            BulkSqlVal::Int(i) => i.to_string(),
            BulkSqlVal::Real(f) => py_float_str(*f),
        }
    }
}

impl rusqlite::ToSql for BulkSqlVal {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, ValueRef};
        Ok(ToSqlOutput::Borrowed(match self {
            BulkSqlVal::Text(s) => ValueRef::Text(s.as_bytes()),
            BulkSqlVal::Int(i) => ValueRef::Integer(*i),
            BulkSqlVal::Real(f) => ValueRef::Real(*f),
        }))
    }
}

/// Python `_fmt_log_val`: log ayrıntısında değeri kısaltır.
fn fmt_log_val(s: &str) -> String {
    let t = s.replace('\n', " ");
    let t = t.trim();
    if t.chars().count() > 80 {
        let prefix: String = t.chars().take(77).collect();
        format!("{}...", prefix)
    } else {
        t.to_string()
    }
}

/// Python `update_record` paritesi: tek alanı günceller, gerçekten değiştiyse
/// aynı transaction içinde `Alan Güncelleme` logu yazar.
fn update_record_tx(
    conn: &rusqlite::Connection,
    user: &str,
    rowid: i64,
    field: &str,
    value: &BulkSqlVal,
) -> Result<bool, String> {
    let sql = format!(
        "SELECT \"IKN\", \"Yuklenici Firma\", \"{}\" FROM data WHERE rowid = ?1",
        field
    );
    let row = conn
        .query_row(&sql, rusqlite::params![rowid], |r| {
            let ikn = r
                .get::<_, Option<rusqlite::types::Value>>(0)?
                .map(|v| sqlite_value_py_str(&v))
                .unwrap_or_default();
            let firma = r
                .get::<_, Option<rusqlite::types::Value>>(1)?
                .map(|v| sqlite_value_py_str(&v))
                .unwrap_or_default();
            let old = r
                .get::<_, Option<rusqlite::types::Value>>(2)?
                .unwrap_or(rusqlite::types::Value::Null);
            Ok((ikn, firma, old))
        })
        .ok();
    let Some((ikn, firma, old_value)) = row else {
        return Ok(false);
    };
    let upd = format!("UPDATE data SET \"{}\" = ?1 WHERE rowid = ?2", field);
    let changed = conn
        .execute(&upd, rusqlite::params![value, rowid])
        .map_err(|e| e.to_string())?;
    if changed > 0 && sqlite_value_py_str(&old_value) != value.py_str() {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let old_s = sqlite_value_py_str(&old_value);
        let new_s = value.py_str();
        let details = format!(
            "ID: {} | IKN: {} | Firma: {} | {}: '{}' → '{}'",
            rowid,
            ikn,
            firma,
            field,
            fmt_log_val(&old_s),
            fmt_log_val(&new_s)
        );
        let _ = conn.execute(
            "INSERT INTO logs (timestamp, user, action, details) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![ts, user, "Alan Güncelleme", details],
        );
    }
    Ok(changed > 0)
}

/// Python `calc_parti_teslim_from_baslama` paritesi (ISO tarih metinleriyle).
fn calc_parti_teslim_from_baslama_str(
    yeni_baslama: &str,
    eski_baslama: &str,
    eski_teslim: &str,
    eski_sure: &str,
) -> String {
    use chrono::NaiveDate;
    let yb = yeni_baslama.trim();
    if yb.is_empty() {
        return String::new();
    }
    let Ok(nb) = NaiveDate::parse_from_str(&yb.chars().take(10).collect::<String>(), "%Y-%m-%d") else {
        return String::new();
    };
    let mut offset: Option<i64> = None;
    if !eski_baslama.trim().is_empty() && !eski_teslim.trim().is_empty() {
        let b = NaiveDate::parse_from_str(&eski_baslama.chars().take(10).collect::<String>(), "%Y-%m-%d");
        let t = NaiveDate::parse_from_str(&eski_teslim.chars().take(10).collect::<String>(), "%Y-%m-%d");
        if let (Ok(b), Ok(t)) = (b, t) {
            let diff = (t - b).num_days();
            if diff >= 0 {
                offset = Some(diff);
            }
        }
    }
    if offset.is_none() {
        // Python `_sure_to_days`: ilk rakamdan önce eksi işareti varsa negatif.
        let s = eski_sure.trim();
        let first = s.char_indices().find(|(_, c)| c.is_ascii_digit()).map(|(i, _)| i);
        let Some(first) = first else { return String::new(); };
        let prefix = &s[..first];
        let neg = prefix.contains('-') || prefix.contains('\u{2212}');
        let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        let Ok(n) = digits.parse::<i64>() else { return String::new(); };
        let days = if neg { -n } else { n };
        if days <= 0 {
            return String::new();
        }
        offset = Some(days - 1);
    }
    let out = nb + chrono::Duration::days(offset.unwrap_or(0));
    out.format("%Y-%m-%d").to_string()
}

fn bulk_sayisal_mi(s: &str) -> bool {
    !s.is_empty()
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_digit() || ".,-+".contains(c))
}

/// Toplu düzenlemede taze okunan tek kayıt (Python `fetch_record_by_rowid` alanları).
#[derive(Clone, Default, Debug)]
struct BulkRecord {
    rowid: i64,
    ikn: String,
    firma: String,
    ihale: String,
    teslim: String,
    tutar_raw: String,
    miktar_raw: String,
    sozlesme: String,
    aciklama: String,
    malzeme: String,
    turu: String,
    usulu: String,
    yak: String,
    ihale_tarihi: String,
    ise_baslama: String,
    sure: String,
    cari: String,
    proje: String,
    kart: String,
    ambar: String,
}

fn load_bulk_records(ids: &[i64]) -> Vec<BulkRecord> {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return Vec::new(); };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let sql = "SELECT rowid, \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \
        \"Parti Son Teslim Tarihi\", \"Parti Tutari\", \"Parti Miktari\", \
        \"Sozlesme Tarihi\", \"Aciklama\", \"Malzeme Detayi\", \
        \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \"Ihale Tarihi\", \
        \"Ise Baslama Tarihi\", \"Parti Teslim Suresi\", \"Cari No\", \
        \"Proje No\", \"Kart No\", \"Teslim Ambari\" FROM data WHERE rowid = ?1";
    let mut out = Vec::new();
    for &rowid in ids {
        let rec = conn.query_row(sql, rusqlite::params![rowid], |r| {
            let get_s = |idx: usize| -> rusqlite::Result<String> {
                let v = r.get::<_, Option<rusqlite::types::Value>>(idx)?;
                Ok(v.map(value_to_string).unwrap_or_default())
            };
            Ok(BulkRecord {
                rowid: r.get::<_, i64>(0)?,
                ikn: get_s(1)?,
                firma: get_s(2)?,
                ihale: get_s(3)?,
                teslim: get_s(4)?,
                tutar_raw: get_s(5)?,
                miktar_raw: get_s(6)?,
                sozlesme: get_s(7)?,
                aciklama: get_s(8)?,
                malzeme: get_s(9)?,
                turu: get_s(10)?,
                usulu: get_s(11)?,
                yak: get_s(12)?,
                ihale_tarihi: get_s(13)?,
                ise_baslama: get_s(14)?,
                sure: get_s(15)?,
                cari: get_s(16)?,
                proje: get_s(17)?,
                kart: get_s(18)?,
                ambar: get_s(19)?,
            })
        });
        if let Ok(rec) = rec {
            out.push(rec);
        }
    }
    out
}

/// Python `BulkEditDialog` başlangıç ortak değerleri: boş olmayan tekil değer.
fn bulk_common_truthy(vals: impl Iterator<Item = String>) -> String {
    let mut uniq: Vec<String> = Vec::new();
    for v in vals {
        if v.is_empty() {
            continue;
        }
        if !uniq.iter().any(|u| *u == v) {
            uniq.push(v);
            if uniq.len() > 1 {
                return String::new();
            }
        }
    }
    uniq.into_iter().next().unwrap_or_default()
}

/// Python `ortak_deger`: tüm kayıtlarda (null = "") trim sonrası aynıysa o değer.
fn bulk_common_all(vals: impl Iterator<Item = String>) -> String {
    let mut first: Option<String> = None;
    for v in vals {
        let t = v.trim().to_string();
        match &first {
            None => first = Some(t),
            Some(f) if *f != t => return String::new(),
            _ => {}
        }
    }
    first.unwrap_or_default()
}

fn bulk_common_date(vals: impl Iterator<Item = String>) -> String {
    let mut uniq: Vec<String> = Vec::new();
    for v in vals {
        if v.is_empty() {
            continue;
        }
        let d: String = v.chars().take(10).collect();
        if !uniq.iter().any(|u| *u == d) {
            uniq.push(d);
            if uniq.len() > 1 {
                return String::new();
            }
        }
    }
    uniq.into_iter().next().unwrap_or_default()
}

fn bulk_date_or_today(iso: &str) -> String {
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let raw: String = if iso.is_empty() { today.clone() } else { iso.chars().take(10).collect() };
    match chrono::NaiveDate::parse_from_str(&raw, "%Y-%m-%d") {
        Ok(_) => fmt_date(&raw),
        Err(_) => fmt_date(&today),
    }
}

/// Toplu düzenleme penceresini verilen rowid'lerden taze DB okumasıyla doldurur.
fn open_bulk_edit_with_rowids(
    ui: &MainWindow,
    ids: &[i64],
    records_store: &Rc<RefCell<Vec<BulkRecord>>>,
) {
    let records = load_bulk_records(ids);
    if records.is_empty() {
        ui.set_status("Düzenlenecek kayıt bulunamadı".into());
        return;
    }
    let n = records.len();
    *records_store.borrow_mut() = records.clone();
    let joined = records.iter().map(|r| r.rowid.to_string()).collect::<Vec<_>>().join(",");
    ui.set_bulk_rowids(joined.into());
    ui.set_bulk_title(format!("Toplu Kayıt Düzenle ({} kayıt)", n).into());
    ui.set_bulk_tab(0);

    let default_ikn = bulk_common_truthy(records.iter().map(|r| r.ikn.clone()));
    let default_firma = bulk_common_truthy(records.iter().map(|r| r.firma.clone()));
    let default_ihale = bulk_common_truthy(records.iter().map(|r| r.ihale.clone()));
    let default_soz_iso = bulk_common_truthy(records.iter().map(|r| r.sozlesme.clone()));
    let default_sozlesme = bulk_date_or_today(&default_soz_iso);

    let raw_miktar = bulk_common_all(records.iter().map(|r| r.miktar_raw.clone()));
    let default_miktar = if bulk_sayisal_mi(&raw_miktar) {
        fmt_number(parse_money_to_f64(&raw_miktar))
    } else {
        String::new()
    };
    let raw_tutar = bulk_common_all(records.iter().map(|r| r.tutar_raw.clone()));
    let default_tutar = if bulk_sayisal_mi(&raw_tutar) {
        fmt_money(parse_money_to_f64(&raw_tutar))
    } else {
        String::new()
    };
    let default_malzeme = bulk_common_all(records.iter().map(|r| r.malzeme.clone()));
    let default_aciklama = bulk_common_all(records.iter().map(|r| r.aciklama.clone()));

    ui.set_bulk_ikn(default_ikn.into());
    ui.set_bulk_firma(default_firma.into());
    ui.set_bulk_ihale(default_ihale.into());
    ui.set_bulk_sozlesme(default_sozlesme.into());
    ui.set_bulk_miktar(default_miktar.clone().into());
    ui.set_bulk_miktar_ph(if default_miktar.is_empty() { "Seçili kayıtlarda ortak miktar yok".into() } else { "".into() });
    ui.set_bulk_malzeme(default_malzeme.clone().into());
    ui.set_bulk_malzeme_ph(if default_malzeme.is_empty() { "Seçili kayıtlarda ortak malzeme detayı yok".into() } else { "".into() });
    ui.set_bulk_tutar(default_tutar.clone().into());
    ui.set_bulk_tutar_ph(if default_tutar.is_empty() { "Seçili kayıtlarda ortak tutar yok".into() } else { "".into() });
    ui.set_bulk_aciklama(default_aciklama.clone().into());
    ui.set_bulk_aciklama_ph(if default_aciklama.is_empty() { "Seçili kayıtlarda ortak açıklama yok".into() } else { "".into() });

    // Tüm onay kutuları başlangıçta işaretsiz; 8 adım kısmi (2) durumunda.
    ui.set_bulk_do_ikn(false);
    ui.set_bulk_do_firma(false);
    ui.set_bulk_do_ihale(false);
    ui.set_bulk_do_sozlesme(false);
    ui.set_bulk_do_miktar(false);
    ui.set_bulk_do_malzeme(false);
    ui.set_bulk_do_tutar(false);
    ui.set_bulk_do_aciklama(false);
    ui.set_bulk_step0(2);
    ui.set_bulk_step1(2);
    ui.set_bulk_step2(2);
    ui.set_bulk_step3(2);
    ui.set_bulk_step4(2);
    ui.set_bulk_step5(2);
    ui.set_bulk_step6(2);
    ui.set_bulk_step7(2);
    ui.set_bulk_do_test_lab(false);
    ui.set_bulk_test_lab("".into());
    ui.set_bulk_do_test_sonuc_lab(false);
    ui.set_bulk_test_sonuc_lab("".into());

    // Detaylı Bilgiler ortak değerleri
    let default_turu = bulk_common_truthy(records.iter().map(|r| r.turu.clone()));
    let default_usulu = bulk_common_truthy(records.iter().map(|r| r.usulu.clone()));
    let raw_yak = bulk_common_truthy(records.iter().map(|r| r.yak.clone()));
    let default_yak = if raw_yak.is_empty() { String::new() } else { fmt_number(parse_money_to_f64(&raw_yak)) };
    let default_ihale_tarihi = bulk_date_or_today(&bulk_common_date(records.iter().map(|r| r.ihale_tarihi.clone())));
    let default_ise = bulk_date_or_today(&bulk_common_date(records.iter().map(|r| r.ise_baslama.clone())));
    let default_ambar = bulk_common_truthy(records.iter().map(|r| r.ambar.clone()));
    let default_cari = format_int_no(&bulk_common_truthy(records.iter().map(|r| r.cari.clone())));
    let default_proje = format_int_no(&bulk_common_truthy(records.iter().map(|r| r.proje.clone())));
    let default_kart = format_int_no(&bulk_common_truthy(records.iter().map(|r| r.kart.clone())));

    let db_path = resolve_db_path();
    let dbp = std::path::Path::new(&db_path);
    ui.set_bulk_turu(default_turu.clone().into());
    ui.set_bulk_turu_options(slint::ModelRc::new(slint::VecModel::from(ihale_list_options_from(dbp, "ihale_turu_list", "Ihale Turu"))));
    ui.set_bulk_usulu(default_usulu.clone().into());
    ui.set_bulk_usulu_options(slint::ModelRc::new(slint::VecModel::from(ihale_list_options_from(dbp, "ihale_usulu_list", "Ihale Usulu"))));
    ui.set_bulk_yak(default_yak.into());
    ui.set_bulk_ihale_tarihi(default_ihale_tarihi.into());
    ui.set_bulk_ise(default_ise.into());
    let mut ambar_opts: Vec<slint::SharedString> = vec!["".into()];
    for a in ambar_names_from(dbp) {
        ambar_opts.push(a.into());
    }
    if !default_ambar.is_empty() && !ambar_opts.iter().any(|a| a.as_str() == default_ambar) {
        ambar_opts.push(default_ambar.clone().into());
    }
    ui.set_bulk_ambar_options(slint::ModelRc::new(slint::VecModel::from(ambar_opts)));
    ui.set_bulk_ambar(default_ambar.into());
    ui.set_bulk_cari(default_cari.into());
    ui.set_bulk_proje(default_proje.into());
    ui.set_bulk_kart(default_kart.into());
    ui.set_bulk_do_turu(false);
    ui.set_bulk_do_usulu(false);
    ui.set_bulk_do_yak(false);
    ui.set_bulk_do_ihale_tarihi(false);
    ui.set_bulk_do_ise(false);
    ui.set_bulk_do_ambar(false);
    ui.set_bulk_do_cari(false);
    ui.set_bulk_do_proje(false);
    ui.set_bulk_do_kart(false);

    ui.set_bulk_alert_open(false);
    ui.set_bulk_alert_reload(false);
    ui.set_bulk_confirm_open(false);
    ui.set_bulk_editing(true);
    ui.set_status(format!("Toplu düzenleme: {} kayıt hazırlandı", n).into());
}

fn show_bulk_alert(ui: &MainWindow, title: &str, message: &str, reload: bool) {
    ui.set_bulk_alert_title(title.into());
    ui.set_bulk_alert_message(message.into());
    ui.set_bulk_alert_reload(reload);
    ui.set_bulk_alert_open(true);
}

/// Arayüzdeki tarih metnini (GG.AA.YYYY veya YYYY-MM-DD) ISO tarihe çevirir.
fn bulk_ui_date_iso(s: &str) -> Option<String> {
    let t = s.trim();
    let head: String = t.chars().take(10).collect();
    if let Ok(d) = chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(&head, "%d.%m.%Y") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    None
}

fn bulk_today_iso() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// Python'da `str(float)` / `str(int)` karşılığı (log ve miktar gösterimi).
fn bulk_num_py_str(v: f64) -> String {
    if v.is_finite() && v == v.trunc() {
        format!("{}", v as i64)
    } else {
        py_float_str(v)
    }
}

fn bulk_step_clean_label(idx: usize, text: &str) -> String {
    // Python kodu 1..7 numaralı önekleri temizler; 8. adımda önek kalır.
    let mut out = text.to_string();
    for n in 1..=7 {
        out = out.replace(&format!("{}. ", n), "");
    }
    let _ = idx;
    out
}

fn bulk_preview_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Tarih sırası doğrulaması — hiçbir alan yazılmadan önce çalışır.
/// Sözleşme/İşe Başlama değiştiriliyorsa oluşacak teslim tarihi, başlama
/// tarihinden önce kalıyorsa (gun <= 0) hatalı kayıtları döndürür.
fn bulk_invalid_date_order(
    records: &[BulkRecord],
    do_sozlesme: bool,
    new_sozlesme_iso: &str,
    do_ise: bool,
    new_ise_iso: &str,
) -> Vec<(i64, String)> {
    let mut invalid: Vec<(i64, String)> = Vec::new();
    if !(do_sozlesme || do_ise) {
        return invalid;
    }
    let new_soz_dt = chrono::NaiveDate::parse_from_str(new_sozlesme_iso, "%Y-%m-%d").ok();
    for rec in records {
        let mut teslim = rec.teslim.chars().take(10).collect::<String>();
        let baslama = rec.ise_baslama.chars().take(10).collect::<String>();
        if do_sozlesme && !teslim.is_empty() {
            let old_soz = rec.sozlesme.chars().take(10).collect::<String>();
            if let (Some(ns), Ok(os)) = (new_soz_dt, chrono::NaiveDate::parse_from_str(&old_soz, "%Y-%m-%d")) {
                let delta = (ns - os).num_days();
                if delta != 0 {
                    if let Ok(td) = chrono::NaiveDate::parse_from_str(&teslim, "%Y-%m-%d") {
                        teslim = (td + chrono::Duration::days(delta)).format("%Y-%m-%d").to_string();
                    }
                }
            }
        }
        let mut bas = baslama.clone();
        if do_ise {
            bas = new_ise_iso.to_string();
            let hesap = calc_parti_teslim_from_baslama_str(&bas, &baslama, &teslim, &rec.sure);
            if !hesap.is_empty() {
                teslim = hesap;
            }
        }
        if teslim.is_empty() || bas.is_empty() {
            continue;
        }
        if let (Ok(td), Ok(bd)) = (
            chrono::NaiveDate::parse_from_str(&teslim, "%Y-%m-%d"),
            chrono::NaiveDate::parse_from_str(&bas, "%Y-%m-%d"),
        ) {
            let gun = (td - bd).num_days() + 1;
            if gun <= 0 {
                invalid.push((rec.rowid, teslim));
            }
        }
    }
    invalid
}

/// `on_confirm_bulk_edit`: Python `BulkEditDialog.save_changes` paritesi.
/// Tüm doğrulamalar yazmadan önce yapılır; yazımlar tek transaction'dır.
fn perform_bulk_save(ui: &MainWindow, records: &[BulkRecord]) {
    if records.is_empty() {
        show_bulk_alert(ui, "Hata", "Toplu güncelleme sırasında hata oluştu:\nDüzenlenecek kayıt bulunamadı.", false);
        return;
    }

    let do_ikn = ui.get_bulk_do_ikn();
    let new_ikn = ui.get_bulk_ikn().to_string();
    let do_firma = ui.get_bulk_do_firma();
    let new_firma = ui.get_bulk_firma().to_string();
    let do_ihale = ui.get_bulk_do_ihale();
    let new_ihale = ui.get_bulk_ihale().to_string();
    let do_sozlesme = ui.get_bulk_do_sozlesme();
    let new_sozlesme_iso = if do_sozlesme {
        bulk_ui_date_iso(&ui.get_bulk_sozlesme()).unwrap_or_else(bulk_today_iso)
    } else {
        String::new()
    };
    let do_miktar = ui.get_bulk_do_miktar();
    let new_miktar_f = parse_money_to_f64(&ui.get_bulk_miktar());
    let new_miktar = if new_miktar_f.is_finite() && new_miktar_f == new_miktar_f.trunc() {
        BulkSqlVal::Int(new_miktar_f as i64)
    } else {
        BulkSqlVal::Real(new_miktar_f)
    };
    let do_malzeme = ui.get_bulk_do_malzeme();
    let new_malzeme = ui.get_bulk_malzeme().to_string();
    let do_tutar = ui.get_bulk_do_tutar();
    let new_tutar_f = parse_money_to_f64(&ui.get_bulk_tutar());
    let do_aciklama = ui.get_bulk_do_aciklama();
    let new_aciklama = ui.get_bulk_aciklama().to_string();
    let do_test_start = ui.get_bulk_do_test_lab();
    let new_test_start = ui.get_bulk_test_lab().to_string();
    let do_test_result = ui.get_bulk_do_test_sonuc_lab();
    let new_test_result = ui.get_bulk_test_sonuc_lab().to_string();

    let step_states = [
        ui.get_bulk_step0(), ui.get_bulk_step1(), ui.get_bulk_step2(), ui.get_bulk_step3(),
        ui.get_bulk_step4(), ui.get_bulk_step5(), ui.get_bulk_step6(), ui.get_bulk_step7(),
    ];
    let step_labels = [
        "1. Ambar Teslimi Gerçekleşti",
        "2. Heyet Başkanına Haber Verildi",
        "3. Testler Başladı",
        "4. Test Sonuçları Geldi",
        "5. Kabul Raporu imzada",
        "6. Kabul Yapıldı",
        "7. Fatura Kesildi",
        "8. Ödeme Belgesi Oluşturuldu",
    ];
    let step_cols = [
        "Ambar teslimi gerceklesti",
        "Heyet Baskanina Haber Verildi",
        "Testler basladi",
        "Test sonuclari geldi",
        "Muayene - Kabul  Evragi imzada",
        "Kabul Yapildi",
        "Fatura Kesildi",
        "Odeme Emri Hazirlandi",
    ];

    let do_turu = ui.get_bulk_do_turu();
    let new_turu = ui.get_bulk_turu().to_string();
    let do_usulu = ui.get_bulk_do_usulu();
    let new_usulu = ui.get_bulk_usulu().to_string();
    let do_yak = ui.get_bulk_do_yak();
    let new_yak_text = ui.get_bulk_yak().to_string();
    let new_yak_f = parse_money_to_f64(&new_yak_text);
    let do_ihale_tarihi = ui.get_bulk_do_ihale_tarihi();
    let new_ihale_tarihi_iso = if do_ihale_tarihi {
        bulk_ui_date_iso(&ui.get_bulk_ihale_tarihi()).unwrap_or_else(bulk_today_iso)
    } else {
        String::new()
    };
    let do_ise = ui.get_bulk_do_ise();
    let new_ise_iso = if do_ise {
        bulk_ui_date_iso(&ui.get_bulk_ise()).unwrap_or_else(bulk_today_iso)
    } else {
        String::new()
    };
    let do_ambar = ui.get_bulk_do_ambar();
    let new_ambar = ui.get_bulk_ambar().to_string();
    let do_cari = ui.get_bulk_do_cari();
    let new_cari = ui.get_bulk_cari().to_string();
    let do_proje = ui.get_bulk_do_proje();
    let new_proje = ui.get_bulk_proje().to_string();
    let do_kart = ui.get_bulk_do_kart();
    let new_kart = ui.get_bulk_kart().to_string();

    let any_step = step_states.iter().any(|st| *st == 0 || *st == 1);
    let any_changes = do_ikn || do_firma || do_ihale || do_sozlesme || do_miktar || do_malzeme
        || do_tutar || do_aciklama || do_test_start || do_test_result || any_step
        || do_turu || do_usulu || do_yak || do_ihale_tarihi || do_ise || do_ambar
        || do_cari || do_proje || do_kart;
    if !any_changes {
        show_bulk_alert(ui, "Uyarı", "Hiçbir değişiklik seçilmedi.", false);
        return;
    }

    let mut value_details: Vec<String> = Vec::new();
    if do_ikn { value_details.push(format!("IKN: {}", new_ikn)); }
    if do_firma { value_details.push(format!("Firma: {}", new_firma)); }
    if do_ihale { value_details.push(format!("İhale Adı: {}", bulk_preview_chars(&new_ihale, 60))); }
    if do_sozlesme { value_details.push(format!("Sözleşme: {}", new_sozlesme_iso)); }
    if do_miktar { value_details.push(format!("Parti Miktarı: {}", bulk_num_py_str(new_miktar_f))); }
    if do_malzeme { value_details.push(format!("Malzeme: {}", bulk_preview_chars(&new_malzeme, 60))); }
    if do_tutar { value_details.push(format!("Parti Tutarı: {}", py_float_str(new_tutar_f))); }
    if do_aciklama { value_details.push(format!("Açıklama: {}", bulk_preview_chars(&new_aciklama, 60))); }
    if do_test_start { value_details.push(format!("Test Başlangıç: {}", new_test_start)); }
    if do_test_result { value_details.push(format!("Test Sonuç: {}", new_test_result)); }
    for (i, st) in step_states.iter().enumerate() {
        if *st == 1 || *st == 0 {
            let clean = bulk_step_clean_label(i, step_labels[i]);
            if *st == 1 {
                value_details.push(format!("{}: ○ → ✓", clean));
            } else {
                value_details.push(format!("{}: ✓ → ○", clean));
            }
        }
    }
    if do_turu { value_details.push(format!("İhale Türü: {}", new_turu)); }
    if do_usulu { value_details.push(format!("İhale Usulü: {}", new_usulu)); }
    if do_yak { value_details.push(format!("Yak. Maliyet: {}", new_yak_text)); }
    if do_ihale_tarihi { value_details.push(format!("İhale Tarihi: {}", new_ihale_tarihi_iso)); }
    if do_ise { value_details.push(format!("İşe Başlama: {}", new_ise_iso)); }
    if do_cari { value_details.push(format!("Cari No: {}", new_cari)); }
    if do_proje { value_details.push(format!("Proje No: {}", new_proje)); }
    if do_kart { value_details.push(format!("Kart No: {}", new_kart)); }
    if do_ambar { value_details.push(format!("Teslim Ambarı: {}", new_ambar)); }

    // Tarih sırası doğrulaması — hiçbir alan yazılmadan önce.
    {
        let invalid = bulk_invalid_date_order(
            records, do_sozlesme, &new_sozlesme_iso, do_ise, &new_ise_iso,
        );
        if !invalid.is_empty() {
            let mut ornek = String::new();
            for (i, (rid, t)) in invalid.iter().take(5).enumerate() {
                if i > 0 { ornek.push('\n'); }
                ornek.push_str(&format!("    Kayıt {}: Parti Teslim Tarihi {}", rid, t));
            }
            if invalid.len() > 5 { ornek.push_str("\n    ..."); }
            let msg = format!(
                "Seçili {} kayıtta İşe Başlama Tarihi, Parti Teslim Tarihinden sona kalıyor:\n\n{}\n\nBu durumda Parti Teslim Süresi hesaplanamaz. Kaydetmeden önce tarihleri düzeltin ya da 'İşe Başlama Tarihini Güncelle' işaretini kaldırın.",
                invalid.len(), ornek
            );
            show_bulk_alert(ui, "Geçersiz Tarih Sırası", &msg, false);
            return;
        }
    }

    let user = ui.get_current_user().to_string();
    let audit_log = format!(
        "Toplu Düzenleme: {} ({})",
        user,
        chrono::Local::now().format("%d.%m.%Y %H:%M")
    );
    let db_path = resolve_db_path();
    let result = (|| -> Result<usize, String> {
        let mut conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;

        for rec in records {
            let rowid = rec.rowid;
            let upd = |field: &str, val: &BulkSqlVal| -> Result<(), String> {
                update_record_tx(&tx, &user, rowid, field, val)?;
                Ok(())
            };
            if do_ikn { upd("IKN", &BulkSqlVal::Text(new_ikn.clone()))?; }
            if do_firma { upd("Yuklenici Firma", &BulkSqlVal::Text(new_firma.clone()))?; }
            if do_ihale { upd("Ihale Adi", &BulkSqlVal::Text(new_ihale.clone()))?; }

            if do_sozlesme {
                let old_soz = rec.sozlesme.chars().take(10).collect::<String>();
                if let (Ok(ns), Ok(os)) = (
                    chrono::NaiveDate::parse_from_str(&new_sozlesme_iso, "%Y-%m-%d"),
                    chrono::NaiveDate::parse_from_str(&old_soz, "%Y-%m-%d"),
                ) {
                    let delta = (ns - os).num_days();
                    if delta != 0 {
                        let old_teslim = rec.teslim.chars().take(10).collect::<String>();
                        if let Ok(ot) = chrono::NaiveDate::parse_from_str(&old_teslim, "%Y-%m-%d") {
                            let new_teslim = (ot + chrono::Duration::days(delta)).format("%Y-%m-%d").to_string();
                            upd("Parti Son Teslim Tarihi", &BulkSqlVal::Text(new_teslim))?;
                        }
                    }
                }
                upd("Sozlesme Tarihi", &BulkSqlVal::Text(new_sozlesme_iso.clone()))?;
            }
            if do_miktar { upd("Parti Miktari", &new_miktar)?; }
            if do_malzeme { upd("Malzeme Detayi", &BulkSqlVal::Text(new_malzeme.clone()))?; }
            if do_tutar { upd("Parti Tutari", &BulkSqlVal::Real(new_tutar_f))?; }
            if do_aciklama { upd("Aciklama", &BulkSqlVal::Text(new_aciklama.clone()))?; }
            if do_test_start { upd("Testler Basladi Detay", &BulkSqlVal::Text(new_test_start.clone()))?; }
            if do_test_result { upd("Test Sonuclari Geldi Detay", &BulkSqlVal::Text(new_test_result.clone()))?; }

            if do_turu { upd("Ihale Turu", &BulkSqlVal::Text(new_turu.clone()))?; }
            if do_usulu { upd("Ihale Usulu", &BulkSqlVal::Text(new_usulu.clone()))?; }
            if do_yak { upd("Yak. Maliyet", &BulkSqlVal::Real(new_yak_f))?; }

            // Teslim tarihi / süre senkronizasyonu (Python bloğu ile aynı sıra).
            let mut final_teslim = rec.teslim.chars().take(10).collect::<String>();
            let old_baslama = rec.ise_baslama.chars().take(10).collect::<String>();
            let old_sure = rec.sure.clone();
            if do_sozlesme {
                let old_soz = rec.sozlesme.chars().take(10).collect::<String>();
                if let (Ok(ns), Ok(os)) = (
                    chrono::NaiveDate::parse_from_str(&new_sozlesme_iso, "%Y-%m-%d"),
                    chrono::NaiveDate::parse_from_str(&old_soz, "%Y-%m-%d"),
                ) {
                    let delta = (ns - os).num_days();
                    if delta != 0 && !final_teslim.is_empty() {
                        if let Ok(ot) = chrono::NaiveDate::parse_from_str(&final_teslim, "%Y-%m-%d") {
                            final_teslim = (ot + chrono::Duration::days(delta)).format("%Y-%m-%d").to_string();
                        }
                    }
                }
            }
            let mut final_start = old_baslama.clone();
            if do_ise {
                final_start = new_ise_iso.clone();
                let hesaplanan = calc_parti_teslim_from_baslama_str(
                    &final_start, &old_baslama, &final_teslim, &old_sure,
                );
                if !hesaplanan.is_empty() && hesaplanan != final_teslim {
                    final_teslim = hesaplanan.clone();
                    upd("Parti Son Teslim Tarihi", &BulkSqlVal::Text(hesaplanan))?;
                }
            }
            if !final_teslim.is_empty() && !final_start.is_empty() {
                if let (Ok(sd), Ok(ed)) = (
                    chrono::NaiveDate::parse_from_str(&final_start, "%Y-%m-%d"),
                    chrono::NaiveDate::parse_from_str(&final_teslim, "%Y-%m-%d"),
                ) {
                    let calc_dur = (ed - sd).num_days() + 1;
                    if calc_dur > 0 {
                        let new_dur = format!("{} Gün", calc_dur);
                        if old_sure != new_dur {
                            upd("Parti Teslim Suresi", &BulkSqlVal::Text(new_dur))?;
                        }
                    }
                }
            }
            if do_ihale_tarihi { upd("Ihale Tarihi", &BulkSqlVal::Text(new_ihale_tarihi_iso.clone()))?; }
            if do_ise { upd("Ise Baslama Tarihi", &BulkSqlVal::Text(new_ise_iso.clone()))?; }
            if do_cari { upd("Cari No", &BulkSqlVal::Text(new_cari.clone()))?; }
            if do_proje { upd("Proje No", &BulkSqlVal::Text(new_proje.clone()))?; }
            if do_kart { upd("Kart No", &BulkSqlVal::Text(new_kart.clone()))?; }
            if do_ambar {
                // Python burada update_record yerine doğrudan UPDATE kullanır (alan logu yazılmaz).
                tx.execute(
                    "UPDATE data SET \"Teslim Ambari\" = ?1 WHERE rowid = ?2",
                    rusqlite::params![new_ambar, rowid],
                ).map_err(|e| e.to_string())?;
            }
            for (i, st) in step_states.iter().enumerate() {
                if *st == 1 || *st == 0 {
                    let val = if *st == 1 { 1.0 } else { 0.0 };
                    upd(step_cols[i], &BulkSqlVal::Real(val))?;
                }
            }
            upd("SonGuncelleme", &BulkSqlVal::Text(audit_log.clone()))?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(records.len())
    })();

    match result {
        Ok(n) => {
            // Toplu log: Python `BulkEditDialog` başlık + değişiklik özeti + toplam.
            let mut ikns: Vec<String> = records.iter().filter(|r| !r.ikn.is_empty()).map(|r| r.ikn.clone()).collect();
            ikns.sort(); ikns.dedup();
            let mut firmalar: Vec<String> = records.iter().filter(|r| !r.firma.is_empty()).map(|r| r.firma.clone()).collect();
            firmalar.sort(); firmalar.dedup();
            let mut log_header = String::new();
            if !ikns.is_empty() {
                log_header.push_str(&format!("IKN: {}", ikns.iter().take(3).cloned().collect::<Vec<_>>().join("; ")));
                if ikns.len() > 3 {
                    log_header.push_str(&format!(" ...ve {} daha", ikns.len() - 3));
                }
            }
            if !firmalar.is_empty() {
                if !log_header.is_empty() { log_header.push_str(" | "); }
                if firmalar.len() == 1 {
                    log_header.push_str(&firmalar[0]);
                } else {
                    log_header.push_str(&firmalar.iter().take(2).cloned().collect::<Vec<_>>().join("; "));
                    if firmalar.len() > 2 {
                        log_header.push_str(&format!(" ...ve {} daha", firmalar.len() - 2));
                    }
                }
            }
            let log_desc = format!(
                "{}{}{} | Toplam {} kayıt güncellendi",
                if log_header.is_empty() { String::new() } else { format!("{} | ", log_header) },
                value_details.join(" | "),
                if value_details.is_empty() { "" } else { "" },
                n
            );
            // value_details her zaman boş olamaz (any_changes true), yine de güvenli biçim:
            let log_desc = if value_details.is_empty() {
                format!("{}Toplam {} kayıt güncellendi", if log_header.is_empty() { String::new() } else { format!("{} | ", log_header) }, n)
            } else {
                log_desc
            };
            log_action(&user, "Toplu Gelişmiş Düzenleme", &log_desc);
            show_bulk_alert(ui, "Başarılı", &format!("Seçili {} kayıt başarıyla güncellendi.", n), true);
        }
        Err(e) => {
            show_bulk_alert(ui, "Hata", &format!("Toplu güncelleme sırasında hata oluştu:\n{}", e), false);
        }
    }
}

fn load_all_rows() -> Result<Vec<TenderRow>, String> {
    load_rows_where("", &[])
}

#[derive(Clone, Copy, Default)]
struct StepFilters {
    ambar: i32,
    heyet: i32,
    test_basladi: i32,
    test_sonucu: i32,
    kabul_imza: i32,
    kabul: i32,
    fatura: i32,
    odeme: i32,
}

#[derive(Clone, Default)]
struct DateFilter {
    enabled: bool,
    field: i32,
    start: String,
    end: String,
}

fn step_match(filter: i32, value: bool) -> bool {
    match filter {
        1 => value,
        2 => !value,
        _ => true,
    }
}


fn parse_money_to_f64(s: &str) -> f64 {
    // Python parse_money paritesi: TR/EN karışık binlik-ondalık biçimlerini doğru okur.
    let mut t = s.trim().replace("TL", "").trim().to_string();
    if t.is_empty() {
        return 0.0;
    }
    let mut sign = String::new();
    if t.starts_with('-') || t.starts_with('+') {
        sign.push(t.chars().next().unwrap());
        t = t[1..].trim().to_string();
        if t.is_empty() {
            return 0.0;
        }
    }
    let clean = if t.contains(',') && t.contains('.') {
        // Hem nokta hem virgül: TR biçimi (1.234,56)
        t.replace('.', "").replace(',', ".")
    } else if t.contains(',') {
        // Sadece virgül: ondalık
        t.replace(',', ".")
    } else if t.contains('.') {
        // Sadece nokta: son segment 3 haneli ve tamamen rakamsa => binlik
        let segments: Vec<&str> = t.split('.').collect();
        let last = segments.last().copied().unwrap_or("");
        let all_digits = segments.iter().all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()));
        if last.len() == 3 && all_digits {
            t.replace('.', "")
        } else {
            t
        }
    } else {
        t
    };
    format!("{}{}", sign, clean).parse::<f64>().unwrap_or(0.0)
}

fn parse_date_days(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.len() < 10 { return None; }
    // expects YYYY-MM-DD or DD.MM.YYYY
    let (y, m, d): (i64, i64, i64) = if t.chars().nth(4) == Some('-') {
        (t[0..4].parse().ok()?, t[5..7].parse().ok()?, t[8..10].parse().ok()?)
    } else if t.chars().nth(2) == Some('.') {
        (t[6..10].parse().ok()?, t[3..5].parse().ok()?, t[0..2].parse().ok()?)
    } else {
        return None;
    };
    Some(y * 372 + m * 31 + d)
}

fn today_days() -> i64 {
    use chrono::Datelike;
    let now = chrono::Local::now();
    (now.year() as i64) * 372 + (now.month() as i64) * 31 + (now.day() as i64)
}

fn compute_list_summary(rows: &[TenderRow]) -> (usize, f64, usize, usize) {
    let mut total = 0.0;
    let mut overdue = 0usize;
    let mut soon = 0usize;
    let td = today_days();
    for r in rows {
        total += parse_money_to_f64(r.tutar.as_str());
        let done = r.s_odeme; // tamamlanma kriteri: Ödeme Belgesi Oluşturuldu
        if let Some(dd) = parse_date_days(r.teslim.as_str()) {
            let diff = dd - td;
            if !done && diff < 0 { overdue += 1; }
            else if !done && diff <= 15 { soon += 1; }
        }
    }
    (rows.len(), total, overdue, soon)
}

/// Arama anahtarı `needle` bir kaydın metin alanlarından herhangi birinde geçiyor mu?
/// Güncel/Tüm araması ile Takvim araması aynı alanları ve Türkçe harf duyarsız
/// karşılaştırmayı kullanır.
/// Birden fazla terim `,`, `;` veya `|` ile ayrılabilir (OR).
fn tender_matches_search_needle(r: &TenderRow, query: &str) -> bool {
    let raw = query.trim();
    if raw.is_empty() {
        return true;
    }
    let needles: Vec<String> = raw
        .split([',', ';', '|'])
        .map(|s| search_key(s.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    if needles.is_empty() {
        return true;
    }
    let has_any = |s: &str| {
        let hay = search_key(s);
        needles.iter().any(|n| hay.contains(n))
    };
    has_any(r.ikn.as_str())
        || has_any(r.firma.as_str())
        || has_any(r.ihale.as_str())
        || has_any(r.ambar.as_str())
        || has_any(r.parti_no.as_str())
        || has_any(r.aciklama.as_str())
        || has_any(r.son_guncelleme.as_str())
        || has_any(r.teslim_suresi.as_str())
        || has_any(r.test_lab.as_str())
        || has_any(r.test_sonuc_lab.as_str())
        || has_any(r.sozlesme_tarihi.as_str())
        || has_any(r.ihale_tarihi.as_str())
        || has_any(r.ise_baslama.as_str())
        || has_any(r.malzeme.as_str())
        || has_any(r.ihale_turu.as_str())
        || has_any(r.ihale_usulu.as_str())
        || has_any(r.yak_maliyet.as_str())
        || has_any(r.cari_no.as_str())
        || has_any(r.proje_no.as_str())
        || has_any(r.kart_no.as_str())
}

fn apply_filter_sort(
    all: &[TenderRow],
    filter: &str,
    sort_field: i32,
    active_only: bool,
    firma_filter: &str,
    tender_filter: &str,
    step: StepFilters,
    status_filter: i32,
    date: &DateFilter,
) -> Vec<TenderRow> {
    let filter_raw = filter.trim().to_string();
    let firma_filter = firma_filter.trim();
    let tender_filter = tender_filter.trim();
    let mut out: Vec<TenderRow> = all
        .iter()
        .filter(|r| {
            // Güncel görünüm: devam eden kayıtlar = Ödeme Emri Hazırlandı işaretli olmayan
            if active_only && r.s_odeme {
                return false;
            }
            // Tüm sekmesi durum filtresi: tamamlanma kriteri Ödeme Belgesi Oluşturuldu
            // (Güncel sekmesiyle aynı mantık)
            if status_filter == 1 && r.s_odeme {
                return false;
            }
            if status_filter == 2 && !r.s_odeme {
                return false;
            }
            // Tarih filtresi (Python DetailWidget.cb_date_field)
            if date.enabled {
                let raw = match date.field {
                    1 => r.ihale_tarihi.as_str(),
                    2 => r.sozlesme_tarihi.as_str(),
                    3 => r.ise_baslama.as_str(),
                    _ => r.teslim.as_str(),
                };
                let Some(days) = parse_date_days(raw) else { return false; };
                if let Some(start) = parse_date_days(&date.start) {
                    if days < start { return false; }
                }
                if let Some(end) = parse_date_days(&date.end) {
                    if days > end { return false; }
                }
            }
            if !firma_filter.is_empty() && firma_filter != "Tümü" && r.firma.as_str() != firma_filter {
                return false;
            }
            if !tender_filter.is_empty() && tender_filter != "Tümü" && r.ihale.as_str() != tender_filter {
                return false;
            }
            if !(step_match(step.ambar, r.s_ambar)
                && step_match(step.heyet, r.s_heyet)
                && step_match(step.test_basladi, r.s_test_basladi)
                && step_match(step.test_sonucu, r.s_test_sonucu)
                && step_match(step.kabul_imza, r.s_kabul_imza)
                && step_match(step.kabul, r.s_kabul)
                && step_match(step.fatura, r.s_fatura)
                && step_match(step.odeme, r.s_odeme))
            {
                return false;
            }
            tender_matches_search_needle(r, &filter_raw)
        })
        .cloned()
        .collect();
    match sort_field {
        -1 => {}
        1 => out.sort_by(|a, b| a.ikn.cmp(&b.ikn)),
        2 => out.sort_by(|a, b| a.firma.to_lowercase().cmp(&b.firma.to_lowercase())),
        3 => out.sort_by(|a, b| {
            let pa: f64 = a.tutar.replace('.', "").replace(',', ".").parse().unwrap_or(0.0);
            let pb: f64 = b.tutar.replace('.', "").replace(',', ".").parse().unwrap_or(0.0);
            pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
        }),
        _ => out.sort_by_key(|r| parse_date_days(r.teslim.as_str()).unwrap_or(0)),
    }
    out
}

/// Güncel sekmesi kart filtresi: Firma seçiliyken her ihale (IKN + Firma)
/// için en fazla `limit` kayıt tutar; sıra korunur (ilk 2 kayıt ihalesine göre).
fn limit_rows_per_tender(rows: Vec<TenderRow>, limit: usize) -> Vec<TenderRow> {
    if limit == 0 {
        return rows;
    }
    let mut counts: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let key = (r.ikn.to_string(), r.firma.to_string());
        let c = counts.entry(key).or_insert(0);
        if *c < limit {
            *c += 1;
            out.push(r);
        }
    }
    out
}

/// Tüm sekmesi tablo başlığı tıklama sıralaması. `col` Python
/// DETAIL_SUTUN_ADLARI indeksidir (0..28); 29 İşlem `rowid` sırasına göre sıralanır.
fn sort_tum_rows(rows: &mut [TenderRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    if col < 0 || col > 29 {
        return;
    }
    let srt = |a: &str, b: &str| tr_key(&a.to_lowercase()).cmp(&tr_key(&b.to_lowercase()));
    let num = |s: &str| parse_money_to_f64(s);
    let date = |s: &str| parse_date_days(s).unwrap_or(i64::MIN);
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => srt(a.ikn.as_str(), b.ikn.as_str()),
            1 => srt(a.firma.as_str(), b.firma.as_str()),
            2 => srt(a.ihale.as_str(), b.ihale.as_str()),
            3 => date(a.ihale_tarihi.as_str()).cmp(&date(b.ihale_tarihi.as_str())),
            4 => date(a.sozlesme_tarihi.as_str()).cmp(&date(b.sozlesme_tarihi.as_str())),
            5 => date(a.ise_baslama.as_str()).cmp(&date(b.ise_baslama.as_str())),
            6 => srt(a.teslim_suresi.as_str(), b.teslim_suresi.as_str()),
            7 => date(a.teslim.as_str()).cmp(&date(b.teslim.as_str())),
            8 => {
                let pa = a.parti_no.trim().parse::<i64>().unwrap_or(i64::MIN);
                let pb = b.parti_no.trim().parse::<i64>().unwrap_or(i64::MIN);
                pa.cmp(&pb)
            }
            9 => num(a.miktar.as_str()).partial_cmp(&num(b.miktar.as_str())).unwrap_or(Ordering::Equal),
            10 => srt(a.malzeme.as_str(), b.malzeme.as_str()),
            11 => num(a.tutar.as_str()).partial_cmp(&num(b.tutar.as_str())).unwrap_or(Ordering::Equal),
            12 => a.s_ambar.cmp(&b.s_ambar),
            13 => a.s_heyet.cmp(&b.s_heyet),
            14 => a.s_test_basladi.cmp(&b.s_test_basladi),
            15 => a.s_test_sonucu.cmp(&b.s_test_sonucu),
            16 => a.s_kabul_imza.cmp(&b.s_kabul_imza),
            17 => a.s_kabul.cmp(&b.s_kabul),
            18 => a.s_odeme.cmp(&b.s_odeme),
            19 => srt(a.aciklama.as_str(), b.aciklama.as_str()),
            20 => srt(a.ihale_turu.as_str(), b.ihale_turu.as_str()),
            21 => srt(a.ihale_usulu.as_str(), b.ihale_usulu.as_str()),
            22 => num(a.yak_maliyet.as_str()).partial_cmp(&num(b.yak_maliyet.as_str())).unwrap_or(Ordering::Equal),
            23 => srt(a.cari_no.as_str(), b.cari_no.as_str()),
            24 => srt(a.proje_no.as_str(), b.proje_no.as_str()),
            25 => srt(a.kart_no.as_str(), b.kart_no.as_str()),
            26 => srt(a.test_lab.as_str(), b.test_lab.as_str()),
            27 => srt(a.test_sonuc_lab.as_str(), b.test_sonuc_lab.as_str()),
            28 => srt(a.ambar.as_str(), b.ambar.as_str()),
            29 => a.rowid.cmp(&b.rowid),
            _ => Ordering::Equal,
        };
        if desc { ord.reverse() } else { ord }
    });
}

/// Detay penceresi tablo başlıkları. Son sütun başlığı "Açıklama" olsa da
/// görünen değer `ihale` alanıdır; sıralama görünen metni izler.
fn sort_detail_rows(rows: &mut [TenderRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => tr_cmp(a.ikn.as_str(), b.ikn.as_str()),
            1 => int_str_cmp(a.parti_no.as_str(), b.parti_no.as_str()),
            2 => date_cmp(a.teslim.as_str(), b.teslim.as_str()),
            3 => money_cmp(a.tutar.as_str(), b.tutar.as_str()),
            4 => tr_cmp(a.ambar.as_str(), b.ambar.as_str()),
            5 => tr_cmp(a.ihale.as_str(), b.ihale.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// Python `get_ihale_turu_list` / `get_ihale_usulu_list` paritesi:
/// Önce `ihale_turu_list`/`ihale_usulu_list` tabloları; tablo yoksa/boşsa
/// `data` tablosundaki farklı değerler. Boş seçenek başta (Python `addItem("")`).
fn ihale_list_options(table: &str, fallback_col: &str) -> Vec<slint::SharedString> {
    ihale_list_options_from(std::path::Path::new(&resolve_db_path()), table, fallback_col)
}

fn tr_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    tr_key(&a.to_lowercase()).cmp(&tr_key(&b.to_lowercase()))
}

fn date_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    parse_date_days(a).unwrap_or(i64::MIN).cmp(&parse_date_days(b).unwrap_or(i64::MIN))
}

fn money_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    parse_money_to_f64(a)
        .partial_cmp(&parse_money_to_f64(b))
        .unwrap_or(std::cmp::Ordering::Equal)
}

fn int_str_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.trim().parse::<i64>().unwrap_or(i64::MIN)
        .cmp(&b.trim().parse::<i64>().unwrap_or(i64::MIN))
}

fn apply_desc(ord: std::cmp::Ordering, desc: bool) -> std::cmp::Ordering {
    if desc { ord.reverse() } else { ord }
}

/// Sözleşme Bilgileri — sözleşme listesi başlık sıralaması.
fn sort_tender_summary_rows(rows: &mut [TenderSummaryRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => tr_cmp(a.ikn.as_str(), b.ikn.as_str()),
            1 => tr_cmp(a.firma.as_str(), b.firma.as_str()),
            2 => tr_cmp(a.ihale.as_str(), b.ihale.as_str()),
            3 => date_cmp(a.ihale_tarihi.as_str(), b.ihale_tarihi.as_str()),
            4 => date_cmp(a.sozlesme_tarihi.as_str(), b.sozlesme_tarihi.as_str()),
            5 => date_cmp(a.ise_baslama.as_str(), b.ise_baslama.as_str()),
            6 => int_str_cmp(a.teslim_suresi.as_str(), b.teslim_suresi.as_str()),
            7 => date_cmp(a.is_sonu.as_str(), b.is_sonu.as_str()),
            8 => money_cmp(a.yaklasik_maliyet.as_str(), b.yaklasik_maliyet.as_str()),
            9 => money_cmp(a.sozlesme_tutari.as_str(), b.sozlesme_tutari.as_str()),
            10 => int_str_cmp(a.toplam_parti.as_str(), b.toplam_parti.as_str())
                .then_with(|| int_str_cmp(a.kalan_parti.as_str(), b.kalan_parti.as_str())),
            11 => int_str_cmp(a.kalan_parti.as_str(), b.kalan_parti.as_str())
                .then_with(|| int_str_cmp(a.toplam_parti.as_str(), b.toplam_parti.as_str())),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// Seçili sözleşmenin parti listesi başlık sıralaması.
fn sort_part_rows(rows: &mut [PartRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => int_str_cmp(a.parti_no.as_str(), b.parti_no.as_str()),
            1 => date_cmp(a.teslim.as_str(), b.teslim.as_str()),
            2 => money_cmp(a.miktar.as_str(), b.miktar.as_str()),
            3 => money_cmp(a.tutar.as_str(), b.tutar.as_str()),
            4 => tr_cmp(a.durum.as_str(), b.durum.as_str()),
            5 => tr_cmp(a.aciklama.as_str(), b.aciklama.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// Firma özetleri başlık sıralaması.
fn sort_firm_rows(rows: &mut [FirmRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => tr_cmp(a.name.as_str(), b.name.as_str()),
            1 => int_str_cmp(a.tender_count.as_str(), b.tender_count.as_str()),
            2 => int_str_cmp(a.part_count.as_str(), b.part_count.as_str()),
            3 => money_cmp(a.volume.as_str(), b.volume.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// İşlem kayıtları başlık sıralaması.
fn sort_log_rows(rows: &mut [LogRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => date_cmp(a.timestamp.as_str(), b.timestamp.as_str())
                .then_with(|| tr_cmp(a.timestamp.as_str(), b.timestamp.as_str())),
            1 => tr_cmp(a.user.as_str(), b.user.as_str()),
            2 => tr_cmp(a.action.as_str(), b.action.as_str()),
            3 => tr_cmp(a.details.as_str(), b.details.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// Arama için Türkçe büyük/küçük harf duyarsız anahtar.
/// I/ı/İ/i aynı kabul edilir; diğer harflerde Unicode küçültme kullanılır.
fn search_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'İ' | 'I' | 'ı' | 'i' => out.push('i'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Firma Özetleri arama filtresi (Python `FirmSummaryWidget.apply_filter` paritesi:
/// firma adı içinde büyük/küçük harf duyarsız arama).
/// Birden fazla terim için `,`, `;` veya `|` ile ayırın (OR).
fn filter_firm_rows(rows: &[FirmRow], query: &str) -> Vec<FirmRow> {
    let raw = query.trim();
    if raw.is_empty() {
        return rows.to_vec();
    }
    let needles: Vec<String> = raw
        .split([',', ';', '|'])
        .map(|s| search_key(s.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    if needles.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|r| {
            let hay = search_key(r.name.as_str());
            needles.iter().any(|n| hay.contains(n))
        })
        .cloned()
        .collect()
}

/// İşlem Kayıtları arama filtresi (Python `LogWidget.apply_log_filter` paritesi:
/// tarih, kullanıcı, işlem ve detay alanlarında büyük/küçük harf duyarsız arama).
fn filter_log_rows(rows: &[LogRow], query: &str) -> Vec<LogRow> {
    let raw = query.trim();
    if raw.is_empty() {
        return rows.to_vec();
    }
    let needles: Vec<String> = raw
        .split([',', ';', '|'])
        .map(|s| search_key(s.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    if needles.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|r| {
            let hay = format!("{} {} {} {}", search_key(r.timestamp.as_str()), search_key(r.user.as_str()), search_key(r.action.as_str()), search_key(r.details.as_str()));
            needles.iter().any(|n| hay.contains(n))
        })
        .cloned()
        .collect()
}

/// Firma Özetleri: arama + mevcut başlık sıralamasını uygular.
fn firm_rows_for_search(rows: &[FirmRow], query: &str, sort_col: i32, sort_desc: bool) -> Vec<FirmRow> {
    let mut out = filter_firm_rows(rows, query);
    if sort_col >= 0 {
        sort_firm_rows(&mut out, sort_col, sort_desc);
    }
    out
}

fn firm_summary_text(rows: &[FirmRow]) -> String {
    let mut ihale_total: i64 = 0;
    let mut parti_total: i64 = 0;
    let mut tutar_total: f64 = 0.0;
    for r in rows {
        ihale_total += r.tender_count.as_str().trim().parse::<i64>().unwrap_or(0);
        parti_total += r.part_count.as_str().trim().parse::<i64>().unwrap_or(0);
        tutar_total += parse_money_to_f64(r.volume.as_str());
    }
    format!("Toplam: {} firma | {} ihale | {} parti | {} TL", rows.len(), ihale_total, parti_total, fmt_money(tutar_total))
}

/// İşlem Kayıtları: arama + mevcut başlık sıralamasını uygular.
fn log_rows_for_search(rows: &[LogRow], query: &str, sort_col: i32, sort_desc: bool) -> Vec<LogRow> {
    let mut out = filter_log_rows(rows, query);
    if sort_col >= 0 {
        sort_log_rows(&mut out, sort_col, sort_desc);
    }
    out
}

/// Takvim gün özetleri: (toplam, ödemesi tamamlanan, ödenmemiş var mı).
/// Girdi satırları zaten takvim aramasından geçmiş olmalıdır.
fn cal_summarize_rows(
    rows: &[TenderRow],
    today: chrono::NaiveDate,
) -> std::collections::HashMap<String, (i32, i32, bool, bool)> {
    let mut map = std::collections::HashMap::new();
    for r in rows {
        let Some(iso) = bulk_ui_date_iso(r.teslim.as_str()) else { continue; };
        let due = chrono::NaiveDate::parse_from_str(&iso, "%Y-%m-%d").ok();
        let entry = map.entry(iso).or_insert((0, 0, false, false));
        entry.0 += 1;
        if r.s_odeme {
            entry.1 += 1;
        } else if let Some(d) = due {
            if d < today {
                entry.2 = true; // gecikmiş / overdue
            } else {
                entry.3 = true; // henüz teslim tarihi gelmemiş / upcoming
            }
        } else {
            entry.3 = true;
        }
    }
    map
}

/// Ay takvim hücrelerini (42 hücre) gün özetleriyle doldurur.
/// Her hücrenin rezime ek olarak ayın genel özetini de döndürür.
struct MonthlySummary {
    total_count: i32,      // Ayın toplam parti/kayıt adedi (IKN+Firma bilgisi)
    total_amount: String,  // Ayın toplam tutarı (TL formatında)
    paid_count: i32,       // Ödeme belgesi oluşturulmuş kayıt adedi
    paid_amount: String,   // Ödeme belgesi oluşturulmuş tutar
    remaining_count: i32,  // Ödeme belgesi oluşturulmamış kayıt adedi
    remaining_amount: String, // Ödeme belgesi oluşturulmamış tutar
}

fn cal_build_days(
    counts: &std::collections::HashMap<String, (i32, i32, bool, bool)>,
    year: i32,
    month: i32,
) -> Vec<CalDay> {
    use chrono::{Datelike, NaiveDate};
    let mut out = vec![CalDay { num: 0, count: 0, paid: 0, red: false, blue: false }; 42];
    let first = match NaiveDate::from_ymd_opt(year, month as u32, 1) {
        Some(d) => d,
        None => return out,
    };
    let start_col = first.weekday().num_days_from_monday() as usize;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) { 29 } else { 28 }
        }
        _ => 30,
    };
    for d in 1..=days_in_month {
        let idx = start_col + (d as usize) - 1;
        if idx < 42 {
            let key = format!("{:04}-{:02}-{:02}", year, month, d);
            let (count, paid, red, blue) = counts.get(&key).copied().unwrap_or((0, 0, false, false));
            out[idx] = CalDay { num: d, count, paid, red, blue };
        }
    }
    out
}

/// Ayın genel özetini hesaplar (arama filtresi dahil).
/// Ay özeti:
/// - Toplam: ay içindeki kayıt/parti bilgisi adedi (IKN+Firma bilgisi) ve toplam tutar.
/// - Ödenen: "Ödeme Belgesi Oluşturuldu" işaretli kayıt adedi ve tutarı.
/// - Kalan: "Ödeme Belgesi Oluşturuldu" işaretli olmayan kayıt adedi ve tutarı.
fn cal_compute_monthly_summary(rows: &[TenderRow]) -> MonthlySummary {
    let mut total_count = 0i32;
    let mut total_amount_f64 = 0.0_f64;
    let mut paid_count = 0i32;
    let mut paid_amount_f64 = 0.0_f64;
    let mut remaining_count = 0i32;
    let mut remaining_amount_f64 = 0.0_f64;
    for r in rows {
        let tutar_f = parse_money_to_f64(&r.tutar);
        total_count += 1;
        total_amount_f64 += tutar_f;
        if r.s_odeme {
            paid_count += 1;
            paid_amount_f64 += tutar_f;
        } else {
            remaining_count += 1;
            remaining_amount_f64 += tutar_f;
        }
    }
    MonthlySummary {
        total_count,
        total_amount: fmt_money(total_amount_f64),
        paid_count,
        paid_amount: fmt_money(paid_amount_f64),
        remaining_count,
        remaining_amount: fmt_money(remaining_amount_f64),
    }
}

/// Firma detay penceresi tablo başlıkları.
fn sort_firm_detail_rows(rows: &mut [FirmDetailRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => tr_cmp(a.ikn.as_str(), b.ikn.as_str()),
            1 => tr_cmp(a.ihale.as_str(), b.ihale.as_str()),
            2 => money_cmp(a.sozlesme_tutar.as_str(), b.sozlesme_tutar.as_str()),
            3 => date_cmp(a.ihale_tarihi.as_str(), b.ihale_tarihi.as_str()),
            4 => date_cmp(a.sozlesme_tarihi.as_str(), b.sozlesme_tarihi.as_str()),
            5 => date_cmp(a.ise_baslama_tarihi.as_str(), b.ise_baslama_tarihi.as_str()),
            6 => date_cmp(a.is_sonu_tarihi.as_str(), b.is_sonu_tarihi.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

/// Aktif kullanıcılar tablo başlıkları.
fn sort_active_user_rows(rows: &mut [ActiveUserRow], col: i32, desc: bool) {
    use std::cmp::Ordering;
    rows.sort_by(|a, b| {
        let ord = match col {
            0 => tr_cmp(a.username.as_str(), b.username.as_str()),
            1 => tr_cmp(a.role.as_str(), b.role.as_str()),
            2 => tr_cmp(a.hostname.as_str(), b.hostname.as_str()),
            3 => date_cmp(a.started.as_str(), b.started.as_str())
                .then_with(|| tr_cmp(a.started.as_str(), b.started.as_str())),
            4 => int_str_cmp(a.age.as_str(), b.age.as_str()),
            _ => Ordering::Equal,
        };
        apply_desc(ord, desc)
    });
}

fn model_to_vec<T: Clone>(model: &slint::ModelRc<T>) -> Vec<T> {
    (0..model.row_count())
        .filter_map(|i| model.row_data(i))
        .collect()
}

/// Python `tr_key` paritesi: Türkçe alfabetik sıralama anahtarı.
fn tr_key(s: &str) -> Vec<u16> {
    const ALPHABET: &str = "AaBbCcÇçDdEeFfGgĞğHhIıİiJjKkLlMmNnOoÖöPpRrSsŞşTtUuÜüVvYyZz";
    s.chars()
        .map(|c| ALPHABET.chars().position(|x| x == c).map(|i| i as u16).unwrap_or(c as u16))
        .collect()
}

/// Python `get_labs()` paritesi: `labs` tablosundaki adlar, Türkçe alfabetik.
/// Başta boş seçenek (seçim yok) bulunur.
/// Python `get_labs()` paritesi: `labs` tablosundaki adlar, Türkçe alfabetik.
fn lab_names_from(db_path: &std::path::Path) -> Vec<String> {
    let mut vals: Vec<String> = Vec::new();
    if let Ok(conn) = rusqlite::Connection::open(db_path) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        if let Ok(mut stmt) = conn.prepare("SELECT name FROM labs") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                vals = rows
                    .filter_map(|r| r.ok())
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect();
            }
        }
    }
    vals.sort_by(|a, b| tr_key(a).cmp(&tr_key(b)));
    vals.dedup();
    vals
}

/// Python `get_ambar_list()` paritesi: `ambarlar` tablosundaki adlar, `ORDER BY name`.
fn ambar_names_from(db_path: &std::path::Path) -> Vec<String> {
    let mut vals: Vec<String> = Vec::new();
    if let Ok(conn) = rusqlite::Connection::open(db_path) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        if let Ok(mut stmt) = conn.prepare("SELECT name FROM ambarlar ORDER BY name") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, Option<String>>(0)) {
                vals = rows
                    .filter_map(|r| r.ok())
                    .flatten()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect();
            }
        }
    }
    vals
}

/// Seçim penceresi seçeneklerini hedefe göre DB'den üretir.
/// `*-ambar` hedefleri `ambarlar` (tek seçim), diğerleri `labs` (çoklu seçim).
/// Kayıtta olup tabloda bulunmayan değerler listede korunur.
fn top_ms_options_for(
    db_path: &std::path::Path,
    target: &str,
    current: &str,
) -> (String, Vec<MultiSelectOption>) {
    let single = target.ends_with("-ambar");
    let mut names = if single {
        ambar_names_from(db_path)
    } else {
        lab_names_from(db_path)
    };
    for part in current.split(',') {
        let p = part.trim();
        if !p.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(p)) {
            names.push(p.to_string());
        }
    }
    let current_parts: Vec<String> = current
        .split(',')
        .map(|p| p.trim().to_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let opts = names
        .into_iter()
        .map(|n| MultiSelectOption {
            checked: current_parts.iter().any(|c| *c == n.to_lowercase()),
            label: n.into(),
        })
        .collect();
    let title = if single { "Teslim Ambarı Seçimi" } else { "Laboratuvar Seçimi" };
    (title.to_string(), opts)
}

fn ihale_list_options_from(
    db_path: &std::path::Path,
    table: &str,
    fallback_col: &str,
) -> Vec<slint::SharedString> {
    let mut vals: Vec<String> = Vec::new();
    if let Ok(conn) = rusqlite::Connection::open(db_path) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        let sql = format!("SELECT name FROM {}", table);
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                vals = rows
                    .filter_map(|r| r.ok())
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect();
            }
        }
        if vals.is_empty() {
            let sql = format!(
                "SELECT DISTINCT TRIM(\"{0}\") FROM data WHERE TRIM(COALESCE(\"{0}\",'')) <> ''",
                fallback_col
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    vals = rows
                        .filter_map(|r| r.ok())
                        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
                        .filter(|v| !v.is_empty())
                        .collect();
                }
            }
        }
    }
    vals.sort_by(|a, b| tr_key(a).cmp(&tr_key(b)));
    vals.dedup();
    let mut out: Vec<slint::SharedString> = vec!["".into()];
    out.extend(vals.into_iter().map(Into::into));
    out
}

fn suggest_values(column: &str, query: &str, limit: usize) -> Vec<slint::SharedString> {
    fn norm(v: &str) -> String {
        v.to_lowercase()
            .replace('İ', "i")
            .replace('I', "i")
            .replace('ı', "i")
    }
    let q = query.trim();
    let mut out: Vec<slint::SharedString> = Vec::new();
    if q.is_empty() {
        return out;
    }
    let ql = norm(q);
    if let Ok(conn) = rusqlite::Connection::open(resolve_db_path()) {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        // column yalnızca sabit adlarla çağrılır ("Yuklenici Firma", "Ihale Turu", "Ihale Usulu").
        let sql = format!(
            "SELECT DISTINCT TRIM(\"{0}\") FROM data WHERE TRIM(COALESCE(\"{0}\",'')) <> ''",
            column
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                // Satır sonlarını/çoklu boşlukları tekle (ör. "Doğrudan Temin\n22/B")
                let mut vals: Vec<String> = rows
                    .filter_map(|r| r.ok())
                    .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
                    .filter(|v| !v.is_empty())
                    .collect();
                vals.sort_by(|a, b| norm(a).cmp(&norm(b)));
                vals.dedup_by(|a, b| norm(a) == norm(b));
                for v in &vals {
                    if norm(v).starts_with(&ql) {
                        out.push(v.clone().into());
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
                // Ön ek eşleşmesi yoksa içerik eşleşmesi (kullanıcı ortadan yazdıysa).
                if out.is_empty() {
                    for v in &vals {
                        if norm(v).contains(&ql) {
                            out.push(v.clone().into());
                            if out.len() >= limit {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Yazarken bozmayan TR para biçimi: binlik `.`, ondalık `,`.
/// Ondalık kısım en fazla 2 hane (Python format_currency_input paritesi).
fn format_money_live(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == ',' || *c == '.')
        .collect();
    if cleaned.is_empty() {
        return String::new();
    }
    let mut parts = cleaned.splitn(2, ',');
    let int_raw = parts.next().unwrap_or("").replace('.', "");
    let dec_raw = parts.next();

    // Baştaki sıfırları temizle (tek "0" korunur).
    let int_trim = int_raw.trim_start_matches('0');
    let int_digits = if int_trim.is_empty() {
        if int_raw.is_empty() { String::new() } else { "0".to_string() }
    } else {
        int_trim.to_string()
    };

    // Binlik noktaları ekle.
    let mut rev = String::with_capacity(int_digits.len() + int_digits.len() / 3);
    for (i, ch) in int_digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            rev.push('.');
        }
        rev.push(ch);
    }
    let int_formatted: String = rev.chars().rev().collect();

    match dec_raw {
        Some(d) => {
            let dclean: String = d
                .chars()
                .filter(|c| c.is_ascii_digit())
                .take(2)
                .collect();
            let int_part = if int_formatted.is_empty() { "0".to_string() } else { int_formatted };
            format!("{},{}", int_part, dclean)
        }
        None => int_formatted,
    }
}

fn options_source_rows(all: &[TenderRow], active_tab: i32, status_filter: i32) -> Vec<TenderRow> {
    if active_tab == 0 {
        // Güncel sekmesi: Firma/İhale menülerinde sadece devam eden işler
        // (Ödeme Emri Hazırlandı işaretli olmayan kayıtlar)
        all.iter().filter(|r| !r.s_odeme).cloned().collect()
    } else {
        // Tüm sekmesi: menüler seçili durum filtresine göre daralır (Python paritesi).
        match status_filter {
            1 => all.iter().filter(|r| !r.s_odeme).cloned().collect(),
            2 => all.iter().filter(|r| r.s_odeme).cloned().collect(),
            _ => all.to_vec(),
        }
    }
}

fn build_filter_options(all: &[TenderRow], selected_firma: &str) -> (Vec<slint::SharedString>, Vec<slint::SharedString>) {
    let mut firms: Vec<String> = all
        .iter()
        .map(|r| r.firma.to_string())
        .filter(|s| !s.trim().is_empty())
        .collect();
    firms.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    firms.dedup();
    let mut firm_opts = vec![slint::SharedString::from("Tümü")];
    firm_opts.extend(firms.into_iter().map(slint::SharedString::from));

    let mut tenders: Vec<String> = all
        .iter()
        .filter(|r| selected_firma.is_empty() || selected_firma == "Tümü" || r.firma.as_str() == selected_firma)
        .map(|r| r.ihale.to_string())
        .filter(|s| !s.trim().is_empty())
        .collect();
    tenders.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    tenders.dedup();
    let mut tender_opts = vec![slint::SharedString::from("Tümü")];
    tender_opts.extend(tenders.into_iter().map(slint::SharedString::from));
    (firm_opts, tender_opts)
}

fn selected_option(options: &slint::ModelRc<slint::SharedString>, index: i32) -> String {
    if index < 0 { return "Tümü".to_string(); }
    options.row_data(index as usize).map(|s| s.to_string()).unwrap_or_else(|| "Tümü".to_string())
}

fn find_option_index(options: &[slint::SharedString], value: &str) -> i32 {
    if value.is_empty() { return 0; }
    options.iter().position(|v| v.as_str() == value).map(|i| i as i32).unwrap_or(0)
}

fn find_option_index_model(options: &slint::ModelRc<slint::SharedString>, value: &str) -> i32 {
    if value.is_empty() { return 0; }
    for i in 0..options.row_count() {
        if let Some(s) = options.row_data(i) {
            if s.as_str() == value { return i as i32; }
        }
    }
    0
}

/// Sekmeye özgü (Güncel = 0, Tüm = 1) firma/ihale seçenek listelerini veriden
/// yeniden kurar, o sekmenin mevcut Firma/İhale seçimini korur ve seçili
/// değerleri döndürür. İki sekmenin filtre durumu birbirinden bağımsızdır.
fn rebuild_tab_filter_options(ui: &MainWindow, all: &[TenderRow], tab: i32) -> (String, String) {
    let (prev_firma, prev_tender, opt_rows) = if tab == 1 {
        (
            selected_option(&ui.get_tum_firm_options(), ui.get_tum_firm_filter_index()),
            selected_option(&ui.get_tum_tender_options(), ui.get_tum_tender_filter_index()),
            options_source_rows(all, 1, ui.get_list_status_filter()),
        )
    } else {
        (
            selected_option(&ui.get_guncel_firm_options(), ui.get_guncel_firm_filter_index()),
            selected_option(&ui.get_guncel_tender_options(), ui.get_guncel_tender_filter_index()),
            options_source_rows(all, 0, 0),
        )
    };
    let (firm_opts, _) = build_filter_options(&opt_rows, &prev_firma);
    let firm_idx = find_option_index(&firm_opts, &prev_firma);
    let selected_firma = firm_opts.get(firm_idx as usize).cloned().unwrap_or_else(|| "Tümü".into());
    let (firm_opts2, tender_opts) = build_filter_options(&opt_rows, selected_firma.as_str());
    let firm_idx2 = find_option_index(&firm_opts2, selected_firma.as_str());
    let tender_idx = find_option_index(&tender_opts, &prev_tender);
    let chosen_firma = firm_opts2
        .get(firm_idx2 as usize)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "Tümü".to_string());
    let chosen_tender = tender_opts
        .get(tender_idx as usize)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "Tümü".to_string());
    if tab == 1 {
        ui.set_tum_firm_options(slint::ModelRc::new(slint::VecModel::from(firm_opts2)));
        ui.set_tum_tender_options(slint::ModelRc::new(slint::VecModel::from(tender_opts)));
        ui.set_tum_firm_filter_index(firm_idx2);
        ui.set_tum_tender_filter_index(tender_idx);
    } else {
        ui.set_guncel_firm_options(slint::ModelRc::new(slint::VecModel::from(firm_opts2)));
        ui.set_guncel_tender_options(slint::ModelRc::new(slint::VecModel::from(tender_opts)));
        ui.set_guncel_firm_filter_index(firm_idx2);
        ui.set_guncel_tender_filter_index(tender_idx);
    }
    (chosen_firma, chosen_tender)
}

fn parse_date_opt(label: &str, value: &str) -> Result<Option<chrono::NaiveDate>, String> {
    let t = value.trim();
    if t.is_empty() { return Ok(None); }
    chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d")
        .or_else(|_| chrono::NaiveDate::parse_from_str(t, "%d.%m.%Y"))
        .map(Some)
        .map_err(|_| format!("{} geçersiz tarih (GG.AA.YYYY): {}", label, t))
}

fn calc_teslim_suresi(ise_baslama: Option<chrono::NaiveDate>, teslim: Option<chrono::NaiveDate>) -> String {
    match (ise_baslama, teslim) {
        (Some(b), Some(t)) => {
            let gun = (t - b).num_days() + 1;
            if gun > 0 { format!("{} Gün", gun) } else { String::new() }
        }
        _ => String::new(),
    }
}

/// Python QDateEdit.addDays(1) paritesi: geçersiz/boş tarihte girdiyi korur.
fn date_add_days(value: &str, days: i64) -> String {
    let t = value.trim();
    match chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d") {
        Ok(d) => (d + chrono::Duration::days(days)).format("%Y-%m-%d").to_string(),
        Err(_) => value.to_string(),
    }
}

fn count_tender_rows(ikn: &str, firma: &str) -> i64 {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return 0; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    conn.query_row(
        "SELECT COUNT(*) FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2",
        rusqlite::params![ikn, firma],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
}

fn next_parti_no(ikn: &str, firma: &str) -> i32 {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return 1; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let max: Option<i32> = conn
        .query_row(
            "SELECT MAX(CAST(\"Parti No\" AS INTEGER)) FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2",
            rusqlite::params![ikn, firma],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    max.unwrap_or(0) + 1
}

fn batch_context_for(rowid: i64) -> Option<(String, String, String)> {
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).ok()?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    conn.query_row(
        "SELECT \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\" FROM data WHERE rowid=?1",
        rusqlite::params![rowid],
        |r| {
            Ok((
                value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
            ))
        },
    )
    .ok()
}

/// Python NewBatchDialog._save paritesi: N yeni parti ekler, sözleşme/işe başlama/
/// ihale türü/usulü/yak. maliyet/cari-proje-kart/malzeme alanlarını en yüksek
/// parti numaralı satırdan miras alır ve teslim süresini işe başlamadan hesaplar.
fn insert_batch_rows(
    ikn: &str,
    firma: &str,
    ihale: &str,
    sayisi: i32,
    termin: i64,
    ilk_teslim: &str,
    miktar: &str,
    tutar: Option<f64>,
    aciklama: &str,
    user: &str,
) -> Result<i32, String> {
    let db_path = resolve_db_path();

    let (baslangic, last_teslim): (i32, Option<chrono::NaiveDate>) =
        (|| -> Option<(i32, Option<chrono::NaiveDate>)> {
            let conn = rusqlite::Connection::open(&db_path).ok()?;
            let max: Option<i32> = conn
                .query_row(
                    "SELECT MAX(CAST(\"Parti No\" AS INTEGER)) FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2",
                    rusqlite::params![ikn, firma],
                    |r| r.get(0),
                )
                .ok()
                .flatten();
            let last: Option<String> = conn
                .query_row(
                    "SELECT \"Parti Son Teslim Tarihi\" FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2 \
                     ORDER BY CAST(\"Parti No\" AS INTEGER) DESC LIMIT 1",
                    rusqlite::params![ikn, firma],
                    |r| r.get::<_, Option<String>>(0),
                )
                .ok()
                .flatten();
            let last = last.and_then(|s| {
                let t = s.trim();
                let head = t.get(..10).unwrap_or(t);
                chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d").ok()
            });
            Some((max.unwrap_or(0) + 1, last))
        })()
        .unwrap_or((1, None));

    // İlk yeni parti tarihi: boşsa son parti + termin; hiç parti yoksa bugün.
    let start_date = if ilk_teslim.trim().is_empty() {
        last_teslim
            .map(|d| d + chrono::Duration::days(termin))
            .unwrap_or_else(|| chrono::Local::now().date_naive())
    } else {
        let t = ilk_teslim.trim();
        chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d")
            .or_else(|_| chrono::NaiveDate::parse_from_str(t, "%d.%m.%Y"))
            .map_err(|_| "İlk teslim tarihi geçersiz (GG.AA.YYYY)".to_string())?
    };

    let audit = format!(
        "Kayıt: {} ({})",
        user,
        chrono::Local::now().format("%d.%m.%Y %H:%M")
    );

    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| e.to_string())?;

    // Python: en yüksek parti numaralı satırdan ortak alanları miras al.
    let inherited: Option<[String; 11]> = conn
        .query_row(
            "SELECT \"Sozlesme Tarihi\", \"Ise Baslama Tarihi\", \"Parti Teslim Suresi\", \
             \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \"Ihale Tarihi\", \
             \"Cari No\", \"Proje No\", \"Kart No\", \"Malzeme Detayi\" \
             FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2 \
             ORDER BY CAST(COALESCE(NULLIF(\"Parti No\", ''), '0') AS INTEGER) DESC, rowid DESC LIMIT 1",
            rusqlite::params![ikn, firma],
            |r| {
                let mut out: [String; 11] = std::array::from_fn(|_| String::new());
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = value_to_string(r.get::<_, rusqlite::types::Value>(i)?);
                }
                Ok(out)
            },
        )
        .ok();
    let miras = inherited.unwrap_or_else(|| std::array::from_fn(|_| String::new()));
    let eski_sure = miras[2].clone();
    let ise_baslama = miras[1].clone();
    let ise_dt = {
        let t = ise_baslama.trim();
        let head = t.get(..10).unwrap_or(t);
        chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d").ok()
    };

    let mut inserted = 0;
    for i in 0..sayisi {
        let parti_no = baslangic + i;
        let teslim_date = start_date + chrono::Duration::days(termin * i as i64);
        let teslim = teslim_date.format("%Y-%m-%d").to_string();
        let parti_suresi: Option<String> = if let Some(b) = ise_dt {
            let gun = (teslim_date - b).num_days() + 1;
            if gun > 0 {
                Some(format!("{} Gün", gun))
            } else {
                None
            }
        } else if eski_sure.trim().is_empty() {
            None
        } else {
            Some(eski_sure.clone())
        };
        conn.execute(
            "INSERT INTO data (\"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \"Parti No\", \
             \"Parti Son Teslim Tarihi\", \"Parti Miktari\", \"Parti Tutari\", \
             \"Ambar teslimi gerceklesti\", \"Testler basladi\", \"Test sonuclari geldi\", \
             \"Muayene - Kabul  Evragi imzada\", \"Kabul Yapildi\", \"Fatura Kesildi\", \
             \"Odeme Emri Hazirlandi\", \"Aciklama\", \"SonGuncelleme\", \
             \"Sozlesme Tarihi\", \"Ise Baslama Tarihi\", \"Parti Teslim Suresi\", \
             \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \"Ihale Tarihi\", \
             \"Cari No\", \"Proje No\", \"Kart No\", \"Malzeme Detayi\") \
             VALUES (?1,?2,?3,?4,?5,?6,?7,0,0,0,0,0,0,0,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
            rusqlite::params![
                ikn, firma, ihale, parti_no.to_string(), teslim, miktar, tutar,
                aciklama, audit, miras[0], ise_baslama, parti_suresi,
                miras[3], miras[4], miras[5], miras[6], miras[7], miras[8], miras[9], ""
            ],
        )
        .map_err(|e| e.to_string())?;
        inserted += 1;
    }
    Ok(inserted)
}

fn choose_export_path(default_name: &str) -> std::path::PathBuf {
    if let Ok(p) = std::env::var("IHALE_EXPORT_PATH") {
        return std::path::PathBuf::from(p);
    }
    match rfd::FileDialog::new()
        .add_filter("Excel", &["xlsx"])
        .set_file_name(default_name)
        .save_file()
    {
        Some(p) => p,
        None => std::path::PathBuf::from(default_name),
    }
}

fn fmt_money(v: f64) -> String {
    let neg = v < 0.0;
    let av = v.abs();
    let int_part = av.trunc() as i64;
    let frac = ((av - int_part as f64) * 100.0).round() as i64;
    let int_str = int_part.to_string();
    let mut rev = String::new();
    for (i, c) in int_str.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 { rev.push('.'); }
        rev.push(c);
    }
    let int_fmt: String = rev.chars().rev().collect();
    let s = format!("{},{}", int_fmt, format!("{:02}", frac % 100));
    if neg { format!("-{}", s) } else { s }
}

/// Tablo modeli için parasal metin: TR biçimi, birim sadece gösterim katmanında eklenir.
fn display_yak_maliyet(raw: &str) -> String {
    fmt_money(parse_money_to_f64(raw))
}

/// Firma Detay toplam satırı (pencere + CSV): Python `display_money` paritesi.
fn firm_detail_total_text(total: f64) -> String {
    format!("{} TL", fmt_money(total))
}

/// Python format_number paritesi: tam sayıda ondalık göstermez (15000 -> "15.000"),
/// küsuratlıda iki hane (virgülle) gösterir.
fn fmt_number(v: f64) -> String {
    if (v - v.trunc()).abs() < 1e-9 {
        let neg = v < 0.0;
        let digits = (v.abs() as i64).to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i) % 3 == 0 { out.push('.'); }
            out.push(c);
        }
        if neg { format!("-{}", out) } else { out }
    } else {
        fmt_money(v)
    }
}

/// Python format_date_tr paritesi: YYYY-MM-DD -> DD.MM.YYYY (saat varsa atılır).
fn fmt_date(s: &str) -> String {
    let t = s.trim();
    if t.len() < 10 {
        return t.to_string();
    }
    let head = &t[..10];
    let parts: Vec<&str> = head.split('-').collect();
    if parts.len() == 3 && parts[0].len() == 4 {
        return format!("{}.{}.{}", parts[2], parts[1], parts[0]);
    }
    // Zaten DD.MM.YYYY veya başka biçim: olduğu gibi bırak.
    head.to_string()
}

/// DB'ye/form alanına yazılacak ISO tarih (YYYY-MM-DD).
#[allow(dead_code)]
fn iso_date(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 10 { t[..10].to_string() } else { t.to_string() }
}

/// Python'ın Cari/Proje/Kart No biçimi: yalnızca rakamlardan (nokta hariç)
/// oluşuyorsa binlik noktalı tam sayı, aksi halde metin olduğu gibi.
fn format_int_no(s: &str) -> String {
    let t = s.trim();
    if !t.is_empty() && t.replace('.', "").chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = t.replace('.', "").parse::<u128>() {
            let digits = n.to_string();
            let mut out = String::new();
            for (i, c) in digits.chars().enumerate() {
                if i > 0 && (digits.len() - i) % 3 == 0 {
                    out.push('.');
                }
                out.push(c);
            }
            return out;
        }
    }
    t.to_string()
}

fn load_tender_summaries(status_filter: i32, filter: &str) -> Result<(Vec<TenderSummaryRow>, f64, f64), String> {
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let needle = filter.trim().to_lowercase();
    let mut stmt = conn.prepare(
        "SELECT \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \"Ihale Tarihi\", \"Sozlesme Tarihi\",          \"Ise Baslama Tarihi\", \"Parti Teslim Suresi\", \"Yak. Maliyet\",          \"Parti Tutari\", \"Fatura Kesildi\", \"Odeme Emri Hazirlandi\", \"Parti Son Teslim Tarihi\"          FROM data"
    ).map_err(|e| e.to_string())?;
    struct Acc {
        ikn: String, firma: String, ihale: String, ihale_tarihi: String, sozlesme_tarihi: String,
        ise_baslama: String, teslim_suresi: String, is_sonu: String, yaklasik_maliyet: f64,
        sozlesme_tutari: f64, total_parts: i32, remaining_parts: i32, total_amount: f64, remaining_amount: f64,
    }
    let mut map: std::collections::BTreeMap<(String,String), Acc> = std::collections::BTreeMap::new();
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?.unwrap_or_default(),
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(7)?.unwrap_or(rusqlite::types::Value::Null)),
            value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(8)?.unwrap_or(rusqlite::types::Value::Null)),
            value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(9)?.unwrap_or(rusqlite::types::Value::Null)),
            value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(10)?.unwrap_or(rusqlite::types::Value::Null)),
            r.get::<_, Option<String>>(11)?.unwrap_or_default(),
        ))
    }).map_err(|e| e.to_string())?;
    for row in rows {
        let (ikn,firma,ihale,ihale_tarihi,sozlesme_tarihi,ise_baslama,teslim_suresi,yak_maliyet,parti_tutari,fatura,odeme,parti_teslim) = row.map_err(|e| e.to_string())?;
        let haystack = format!("{} {} {}", ikn, firma, ihale).to_lowercase();
        if !needle.is_empty() && !haystack.contains(&needle) { continue; }
        let key = (ikn.clone(), firma.clone());
        let e = map.entry(key).or_insert(Acc{
            ikn: ikn.clone(), firma: firma.clone(), ihale: ihale.clone(),
            ihale_tarihi: fmt_date(&ihale_tarihi), sozlesme_tarihi: fmt_date(&sozlesme_tarihi),
            ise_baslama: fmt_date(&ise_baslama), teslim_suresi: teslim_suresi.clone(),
            is_sonu: String::new(), yaklasik_maliyet: yak_maliyet, sozlesme_tutari: 0.0,
            total_parts: 0, remaining_parts: 0, total_amount: 0.0, remaining_amount: 0.0,
        });
        e.total_parts += 1;
        e.total_amount += parti_tutari;
        e.sozlesme_tutari += parti_tutari;
        let is_remaining = fatura == 0.0 && odeme == 0.0;
        if is_remaining { e.remaining_parts += 1; e.remaining_amount += parti_tutari; }
        if e.ihale.is_empty() { e.ihale = ihale; }
        if e.yaklasik_maliyet == 0.0 { e.yaklasik_maliyet = yak_maliyet; }
        let pt = parti_teslim.trim();
        if pt.len() >= 10 {
            let d = &pt[..10];
            if e.is_sonu.is_empty() || d > e.is_sonu.as_str() { e.is_sonu = d.to_string(); }
        }
    }
    let mut out = Vec::new();
    let mut total_sum2 = 0.0f64;
    let mut remaining_sum2 = 0.0f64;
    for (_k, a) in map {
        let status = if a.total_parts > 0 && a.remaining_parts == 0 { 2 } else { 1 };
        if status_filter == 1 && status != 1 { continue; }
        if status_filter == 2 && status != 2 { continue; }
        total_sum2 += a.total_amount;
        remaining_sum2 += a.remaining_amount;
        let computed_teslim_suresi = {
            let b = parse_date_opt("ise_baslama", &a.ise_baslama).ok().flatten();
            let t = parse_date_opt("is_sonu", &a.is_sonu).ok().flatten();
            let s = calc_teslim_suresi(b, t);
            if s.is_empty() { a.teslim_suresi.clone() } else { s }
        };
        out.push(TenderSummaryRow {
            selected: false,
            ikn: a.ikn.into(),
            firma: a.firma.into(),
            ihale: a.ihale.into(),
            ihale_tarihi: a.ihale_tarihi.into(),
            sozlesme_tarihi: a.sozlesme_tarihi.into(),
            ise_baslama: a.ise_baslama.into(),
            teslim_suresi: computed_teslim_suresi.into(),
            is_sonu: fmt_date(&a.is_sonu).into(),
            yaklasik_maliyet: fmt_money(a.yaklasik_maliyet).into(),
            sozlesme_tutari: fmt_money(a.sozlesme_tutari).into(),
            toplam_parti: a.total_parts.to_string().into(),
            kalan_parti: a.remaining_parts.to_string().into(),
        });
    }
    Ok((out, total_sum2, remaining_sum2))
}

fn load_parts_for(ikn: &str, firma: &str) -> Result<(Vec<PartRow>, f64), String> {
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let mut stmt = conn.prepare(
        "SELECT rowid, \"Parti No\", \"Parti Son Teslim Tarihi\", \"Parti Miktari\", \"Parti Tutari\",          \"Fatura Kesildi\", \"Odeme Emri Hazirlandi\", COALESCE(\"Aciklama\",'')          FROM data WHERE \"IKN\" = ?1 AND \"Yuklenici Firma\" = ?2 ORDER BY CAST(\"Parti No\" AS INTEGER)"
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(rusqlite::params![ikn, firma], |r| {
        let rowid: i64 = r.get(0)?;
        let parti = value_to_string(r.get::<_, rusqlite::types::Value>(1)?);
        let teslim = value_to_string(r.get::<_, rusqlite::types::Value>(2)?);
        let miktar = value_to_f64(r.get::<_, rusqlite::types::Value>(3)?);
        let tutar = value_to_f64(r.get::<_, rusqlite::types::Value>(4)?);
        let fatura = value_to_f64(r.get::<_, rusqlite::types::Value>(5)?);
        let odeme = value_to_f64(r.get::<_, rusqlite::types::Value>(6)?);
        let aciklama = value_to_string(r.get::<_, rusqlite::types::Value>(7)?);
        Ok((rowid, parti, teslim, miktar, tutar, fatura, odeme, aciklama))
    }).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut pending = 0.0f64;
    for row in rows {
        let (rowid, parti, teslim, miktar, tutar, fatura, odeme, aciklama) = row.map_err(|e| e.to_string())?;
        let durum = if odeme != 0.0 { "Ödendi" } else if fatura != 0.0 { "Fatura Kesildi" } else { "Bekliyor" };
        if fatura == 0.0 && odeme == 0.0 { pending += tutar; }
        out.push(PartRow {
            rowid: rowid as i32,
            parti_no: parti.into(),
            teslim: fmt_date(&teslim).into(),
            miktar: fmt_money(miktar).into(),
            tutar: fmt_money(tutar).into(),
            durum: durum.into(),
            aciklama: aciklama.into(),
        });
    }
    Ok((out, pending))
}

fn parse_hex_color(s: &str) -> Option<slint::Color> {
    let t = s.trim().trim_start_matches('#');
    if t.len() != 6 { return None; }
    let r = u8::from_str_radix(&t[0..2], 16).ok()?;
    let g = u8::from_str_radix(&t[2..4], 16).ok()?;
    let b = u8::from_str_radix(&t[4..6], 16).ok()?;
    Some(slint::Color::from_rgb_u8(r, g, b))
}

fn color_to_hex(c: &slint::Color) -> String {
    format!("#{:02X}{:02X}{:02X}", c.red(), c.green(), c.blue())
}

fn ensure_ui_settings_table(conn: &rusqlite::Connection) -> Result<(), String> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS ui_settings (username TEXT PRIMARY KEY, button_font_size REAL, button_text_color TEXT, button_min_width REAL, label_font_size REAL, label_color TEXT);")
        .map_err(|e| e.to_string())?;
    for col in [
        "card_title_font_size REAL",
        "card_label_font_size REAL",
        "card_value_font_size REAL",
        "table_header_font_size REAL",
        "table_cell_font_size REAL",
        "tab_font_size REAL",
        "section_title_font_size REAL",
        "status_font_size REAL",
        "tab_active_bg TEXT",
        "tab_inactive_bg TEXT",
        "card_step_font_size REAL",
        "theme_name TEXT",
    ] {
        let _ = conn.execute(&format!("ALTER TABLE ui_settings ADD COLUMN {}", col), []);
    }
    Ok(())
}

fn load_ui_settings_for_user(ui: &MainWindow, username: &str) {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    if ensure_ui_settings_table(&conn).is_err() { return; }
    let row = conn.query_row(
        "SELECT button_font_size, button_text_color, button_min_width, label_font_size, label_color,
                card_title_font_size, card_label_font_size, card_value_font_size,
                table_header_font_size, table_cell_font_size, tab_font_size, section_title_font_size, status_font_size,
                tab_active_bg, tab_inactive_bg, card_step_font_size
         FROM ui_settings WHERE username=?1",
        rusqlite::params![username],
        |r| Ok((
            r.get::<_, f64>(0)?, r.get::<_, String>(1)?, r.get::<_, f64>(2)?, r.get::<_, f64>(3)?, r.get::<_, String>(4)?,
            r.get::<_, Option<f64>>(5)?, r.get::<_, Option<f64>>(6)?, r.get::<_, Option<f64>>(7)?,
            r.get::<_, Option<f64>>(8)?, r.get::<_, Option<f64>>(9)?, r.get::<_, Option<f64>>(10)?, r.get::<_, Option<f64>>(11)?, r.get::<_, Option<f64>>(12)?,
            r.get::<_, Option<String>>(13)?, r.get::<_, Option<String>>(14)?, r.get::<_, Option<f64>>(15)?,
        )),
    ).ok();
    let style = ui.global::<UiStyle>();
    let set_len = |v: f64, min: f64, max: f64, def: f32| -> f32 {
        if v >= min && v <= max { v as f32 } else { def }
    };
    if let Some((bfs, btc, bmw, lfs, lc, ct, cl, cv, th, tc, tab, sec, st, tab_a, tab_i, cstep)) = row {
        style.set_button_font_size(set_len(bfs, 10.0, 24.0, 13.0));
        if bmw >= 40.0 && bmw <= 220.0 { style.set_button_min_width(bmw as f32); }
        style.set_label_font_size(set_len(lfs, 10.0, 24.0, 13.0));
        if let Some(c) = parse_hex_color(&btc) { style.set_button_text_color(slint::Brush::from(c)); }
        if let Some(c) = parse_hex_color(&lc) { style.set_label_color(slint::Brush::from(c)); }
        style.set_card_title_font_size(set_len(ct.unwrap_or(16.0), 10.0, 30.0, 16.0));
        style.set_card_label_font_size(set_len(cl.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_card_value_font_size(set_len(cv.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_card_step_font_size(set_len(cstep.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_table_header_font_size(set_len(th.unwrap_or(13.0), 10.0, 24.0, 13.0));
        style.set_table_cell_font_size(set_len(tc.unwrap_or(13.0), 10.0, 24.0, 13.0));
        style.set_tab_font_size(set_len(tab.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_section_title_font_size(set_len(sec.unwrap_or(16.0), 10.0, 30.0, 16.0));
        style.set_status_font_size(set_len(st.unwrap_or(12.0), 10.0, 24.0, 12.0));
        if let Some(c) = tab_a.as_deref().and_then(parse_hex_color) { style.set_tab_active_bg(slint::Brush::from(c)); } else { style.set_tab_active_bg(slint::Brush::from(slint::Color::from_rgb_u8(0x25,0x63,0xEB))); }
        if let Some(c) = tab_i.as_deref().and_then(parse_hex_color) { style.set_tab_inactive_bg(slint::Brush::from(c)); } else { style.set_tab_inactive_bg(slint::Brush::from(slint::Color::from_rgb_u8(0xBF,0xDB,0xFE))); }
    } else {
        style.set_button_font_size(13.0);
        style.set_button_text_color(slint::Brush::from(slint::Color::from_rgb_u8(0x1E,0x3A,0x8A)));
        style.set_button_min_width(72.0);
        style.set_label_font_size(13.0);
        style.set_label_color(slint::Brush::from(slint::Color::from_rgb_u8(0x33,0x41,0x55)));
        style.set_card_title_font_size(16.0);
        style.set_card_label_font_size(15.0);
        style.set_card_value_font_size(15.0);
        style.set_card_step_font_size(15.0);
        style.set_table_header_font_size(13.0);
        style.set_table_cell_font_size(13.0);
        style.set_tab_font_size(15.0);
        style.set_section_title_font_size(16.0);
        style.set_status_font_size(12.0);
        style.set_tab_active_bg(slint::Brush::from(slint::Color::from_rgb_u8(0x25,0x63,0xEB)));
        style.set_tab_inactive_bg(slint::Brush::from(slint::Color::from_rgb_u8(0xBF,0xDB,0xFE)));
    }
    let theme = conn.query_row("SELECT theme_name FROM ui_settings WHERE username=?1", rusqlite::params![username], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_else(|| "Açık Klasik".to_string());
    if is_builtin_theme(&theme) {
        apply_theme_preset(ui, &theme);
    } else if !apply_custom_theme_from_db(ui, &theme) {
        apply_theme_preset(ui, "Açık Klasik");
    } else {
        ui.set_ui_theme_name(theme.clone().into());
    }
    // Re-apply stored per-user overrides (font sizes + stored colors) on top of theme
    if let Some((bfs, btc, bmw, lfs, lc, ct, cl, cv, th, tc, tab, sec, st, tab_a, tab_i, cstep)) = conn.query_row(
        "SELECT button_font_size, button_text_color, button_min_width, label_font_size, label_color,
                card_title_font_size, card_label_font_size, card_value_font_size,
                table_header_font_size, table_cell_font_size, tab_font_size, section_title_font_size, status_font_size,
                tab_active_bg, tab_inactive_bg, card_step_font_size
         FROM ui_settings WHERE username=?1",
        rusqlite::params![username],
        |r| Ok((
            r.get::<_, f64>(0)?, r.get::<_, String>(1)?, r.get::<_, f64>(2)?, r.get::<_, f64>(3)?, r.get::<_, String>(4)?,
            r.get::<_, Option<f64>>(5)?, r.get::<_, Option<f64>>(6)?, r.get::<_, Option<f64>>(7)?,
            r.get::<_, Option<f64>>(8)?, r.get::<_, Option<f64>>(9)?, r.get::<_, Option<f64>>(10)?, r.get::<_, Option<f64>>(11)?, r.get::<_, Option<f64>>(12)?,
            r.get::<_, Option<String>>(13)?, r.get::<_, Option<String>>(14)?, r.get::<_, Option<f64>>(15)?,
        )),
    ).ok() {
        let set_len = |v: f64, min: f64, max: f64, def: f32| -> f32 { if v >= min && v <= max { v as f32 } else { def } };
        style.set_button_font_size(set_len(bfs, 10.0, 24.0, 13.0));
        if bmw >= 40.0 && bmw <= 220.0 { style.set_button_min_width(bmw as f32); }
        style.set_label_font_size(set_len(lfs, 10.0, 24.0, 13.0));
        if let Some(c) = parse_hex_color(&btc) { style.set_button_text_color(slint::Brush::from(c)); }
        if let Some(c) = parse_hex_color(&lc) { style.set_label_color(slint::Brush::from(c)); }
        style.set_card_title_font_size(set_len(ct.unwrap_or(16.0), 10.0, 30.0, 16.0));
        style.set_card_label_font_size(set_len(cl.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_card_value_font_size(set_len(cv.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_card_step_font_size(set_len(cstep.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_table_header_font_size(set_len(th.unwrap_or(13.0), 10.0, 24.0, 13.0));
        style.set_table_cell_font_size(set_len(tc.unwrap_or(13.0), 10.0, 24.0, 13.0));
        style.set_tab_font_size(set_len(tab.unwrap_or(15.0), 10.0, 24.0, 15.0));
        style.set_section_title_font_size(set_len(sec.unwrap_or(16.0), 10.0, 30.0, 16.0));
        style.set_status_font_size(set_len(st.unwrap_or(12.0), 10.0, 24.0, 12.0));
        if let Some(c) = tab_a.as_deref().and_then(parse_hex_color) { style.set_tab_active_bg(slint::Brush::from(c)); }
        if let Some(c) = tab_i.as_deref().and_then(parse_hex_color) { style.set_tab_inactive_bg(slint::Brush::from(c)); }
    }
    ui.set_ui_theme_is_builtin(is_builtin_theme(&theme));
    ui.set_ui_theme_name(theme_display_name(&theme).into());
    ui.set_theme_save_name(theme.into());
    refresh_theme_options(ui);
}

fn save_ui_settings_for_user(ui: &MainWindow) {
    let username = ui.get_current_user().to_string();
    if username.trim().is_empty() { return; }
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    if ensure_ui_settings_table(&conn).is_err() { return; }
    let style = ui.global::<UiStyle>();
    let bfs = style.get_button_font_size() as f64;
    let bmw = style.get_button_min_width() as f64;
    let lfs = style.get_label_font_size() as f64;
    let btc = color_to_hex(&style.get_button_text_color().color());
    let lc = color_to_hex(&style.get_label_color().color());
    let ct = style.get_card_title_font_size() as f64;
    let cl = style.get_card_label_font_size() as f64;
    let cv = style.get_card_value_font_size() as f64;
    let th = style.get_table_header_font_size() as f64;
    let tc = style.get_table_cell_font_size() as f64;
    let tab = style.get_tab_font_size() as f64;
    let sec = style.get_section_title_font_size() as f64;
    let st = style.get_status_font_size() as f64;
    let tab_a = color_to_hex(&style.get_tab_active_bg().color());
    let tab_i = color_to_hex(&style.get_tab_inactive_bg().color());
    let cstep = style.get_card_step_font_size() as f64;
    let theme = normalize_theme_name(&ui.get_ui_theme_name().to_string()).to_string();
    let _ = conn.execute(
        "INSERT INTO ui_settings(username, button_font_size, button_text_color, button_min_width, label_font_size, label_color, card_title_font_size, card_label_font_size, card_value_font_size, table_header_font_size, table_cell_font_size, tab_font_size, section_title_font_size, status_font_size, tab_active_bg, tab_inactive_bg, card_step_font_size, theme_name)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
         ON CONFLICT(username) DO UPDATE SET
            button_font_size=excluded.button_font_size, button_text_color=excluded.button_text_color, button_min_width=excluded.button_min_width,
            label_font_size=excluded.label_font_size, label_color=excluded.label_color,
            card_title_font_size=excluded.card_title_font_size, card_label_font_size=excluded.card_label_font_size, card_value_font_size=excluded.card_value_font_size,
            table_header_font_size=excluded.table_header_font_size, table_cell_font_size=excluded.table_cell_font_size,
            tab_font_size=excluded.tab_font_size, section_title_font_size=excluded.section_title_font_size, status_font_size=excluded.status_font_size,
            tab_active_bg=excluded.tab_active_bg, tab_inactive_bg=excluded.tab_inactive_bg, card_step_font_size=excluded.card_step_font_size,
            theme_name=excluded.theme_name",
        rusqlite::params![username, bfs, btc, bmw, lfs, lc, ct, cl, cv, th, tc, tab, sec, st, tab_a, tab_i, cstep, theme],
    );
}



fn ensure_ui_themes_table(conn: &rusqlite::Connection) -> Result<(), String> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS ui_themes (
        name TEXT PRIMARY KEY,
        owner_username TEXT NOT NULL,
        page_bg TEXT, surface_bg TEXT, surface_alt_bg TEXT, border TEXT, border_strong TEXT,
        text_color TEXT, text_muted TEXT, primary_color TEXT, primary_hover TEXT, primary_pressed TEXT, primary_soft TEXT,
        button_text_color TEXT, label_color TEXT, tab_active_bg TEXT, tab_inactive_bg TEXT,
        table_row_bg TEXT, table_row_alt_bg TEXT, table_selected_bg TEXT, table_selected_border TEXT, table_header_bg TEXT,
        created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS hidden_themes (name TEXT PRIMARY KEY, hidden_by TEXT, hidden_at TEXT);").map_err(|e| e.to_string())?;
    Ok(())
}

fn is_theme_hidden(name: &str) -> bool {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return false; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    let _ = ensure_ui_themes_table(&conn);
    conn.query_row("SELECT 1 FROM hidden_themes WHERE name=?1", rusqlite::params![name], |_| Ok(())).is_ok()
}

fn builtin_theme_names() -> Vec<String> {
    vec!["Açık Klasik".into(), "Okyanus Mavisi".into(), "Gül Kurusu".into(), "Koyu Gece".into(), "Orman Yeşili".into()]
}

fn theme_display_name(name: &str) -> String {
    if name == "Açık Klasik" { "Açık Klasik (Varsayılan)".to_string() } else { name.to_string() }
}
fn normalize_theme_name(name: &str) -> &str {
    let t = name.trim();
    if t == "Açık Klasik (Varsayılan)" { "Açık Klasik" } else { t }
}
fn is_builtin_theme(name: &str) -> bool {
    let n = normalize_theme_name(name);
    builtin_theme_names().iter().any(|x| x == n)
}

fn load_custom_theme_names() -> Vec<(String, String)> { // (name, owner)
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return vec![]; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    if ensure_ui_themes_table(&conn).is_err() { return vec![]; }
    let mut stmt = match conn.prepare("SELECT name, owner_username FROM ui_themes ORDER BY name COLLATE NOCASE") { Ok(s)=>s, Err(_)=>return vec![] };
    let rows = stmt.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).ok();
    let mut out = vec![];
    if let Some(rows) = rows { for r in rows.flatten() { out.push(r); } }
    out
}

fn refresh_theme_options(ui: &MainWindow) {
    let mut names: Vec<String> = builtin_theme_names().into_iter().filter(|n| !is_theme_hidden(n)).map(|n| theme_display_name(&n)).collect();
    for (n, _owner) in load_custom_theme_names() { if !is_builtin_theme(&n) && !is_theme_hidden(&n) { names.push(n); } }
    let items: Vec<slint::SharedString> = names.into_iter().map(Into::into).collect();
    ui.set_theme_options(slint::ModelRc::new(slint::VecModel::from(items)));
}

fn apply_custom_theme_from_db(ui: &MainWindow, name: &str) -> bool {
    let db_path = resolve_db_path();
    let Ok(conn) = rusqlite::Connection::open(&db_path) else { return false; };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    if ensure_ui_themes_table(&conn).is_err() { return false; }
    let row = conn.query_row(
        "SELECT page_bg,surface_bg,surface_alt_bg,border,border_strong,text_color,text_muted,primary_color,primary_hover,primary_pressed,primary_soft,button_text_color,label_color,tab_active_bg,tab_inactive_bg,table_row_bg,table_row_alt_bg,table_selected_bg,table_selected_border,table_header_bg
         FROM ui_themes WHERE name=?1",
        rusqlite::params![name],
        |r| Ok((
            r.get::<_,Option<String>>(0)?, r.get::<_,Option<String>>(1)?, r.get::<_,Option<String>>(2)?, r.get::<_,Option<String>>(3)?, r.get::<_,Option<String>>(4)?,
            r.get::<_,Option<String>>(5)?, r.get::<_,Option<String>>(6)?, r.get::<_,Option<String>>(7)?, r.get::<_,Option<String>>(8)?, r.get::<_,Option<String>>(9)?,
            r.get::<_,Option<String>>(10)?, r.get::<_,Option<String>>(11)?, r.get::<_,Option<String>>(12)?, r.get::<_,Option<String>>(13)?, r.get::<_,Option<String>>(14)?,
            r.get::<_,Option<String>>(15)?, r.get::<_,Option<String>>(16)?, r.get::<_,Option<String>>(17)?, r.get::<_,Option<String>>(18)?, r.get::<_,Option<String>>(19)?,
        ))
    ).ok();
    let Some(v) = row else { return false; };
    let style = ui.global::<UiStyle>();
    let set = |val: &Option<String>, apply: &mut dyn FnMut(slint::Color)| {
        if let Some(c) = val.as_deref().and_then(parse_hex_color) { apply(c); }
    };
    set(&v.0, &mut |c| style.set_page_bg(slint::Brush::from(c)));
    set(&v.1, &mut |c| style.set_surface_bg(slint::Brush::from(c)));
    set(&v.2, &mut |c| style.set_surface_alt_bg(slint::Brush::from(c)));
    set(&v.3, &mut |c| style.set_border(slint::Brush::from(c)));
    set(&v.4, &mut |c| style.set_border_strong(slint::Brush::from(c)));
    set(&v.5, &mut |c| style.set_text(slint::Brush::from(c)));
    set(&v.6, &mut |c| style.set_text_muted(slint::Brush::from(c)));
    set(&v.7, &mut |c| style.set_primary(slint::Brush::from(c)));
    set(&v.8, &mut |c| style.set_primary_hover(slint::Brush::from(c)));
    set(&v.9, &mut |c| style.set_primary_pressed(slint::Brush::from(c)));
    set(&v.10, &mut |c| style.set_primary_soft(slint::Brush::from(c)));
    set(&v.11, &mut |c| style.set_button_text_color(slint::Brush::from(c)));
    set(&v.12, &mut |c| style.set_label_color(slint::Brush::from(c)));
    set(&v.13, &mut |c| style.set_tab_active_bg(slint::Brush::from(c)));
    set(&v.14, &mut |c| style.set_tab_inactive_bg(slint::Brush::from(c)));
    set(&v.15, &mut |c| style.set_table_row_bg(slint::Brush::from(c)));
    set(&v.16, &mut |c| style.set_table_row_alt_bg(slint::Brush::from(c)));
    set(&v.17, &mut |c| style.set_table_selected_bg(slint::Brush::from(c)));
    set(&v.18, &mut |c| style.set_table_selected_border(slint::Brush::from(c)));
    set(&v.19, &mut |c| style.set_table_header_bg(slint::Brush::from(c)));
    ui.set_ui_theme_name(name.into());
    true
}

fn save_named_theme(ui: &MainWindow, name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() { return Err("Tema adı boş olamaz".into()); }
    if is_builtin_theme(name) { return Err("Hazır temaların üzerine kaydedilemez. Farklı bir ad verin.".into()); }
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    ensure_ui_themes_table(&conn)?;
    let current = ui.get_current_user().to_string();
    let existing_owner: Option<String> = conn.query_row("SELECT owner_username FROM ui_themes WHERE name=?1", rusqlite::params![name], |r| r.get(0)).ok();
    if let Some(owner) = existing_owner {
        if owner != current {
            return Err("Bu tema başka bir kullanıcı tarafından oluşturulmuş. Üzerine yalnız oluşturan kullanıcı kaydedebilir.".into());
        }
    }
    let owner = current;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let style = ui.global::<UiStyle>();
    let g = |b: slint::Brush| color_to_hex(&b.color());
    conn.execute(
        "INSERT INTO ui_themes(name,owner_username,page_bg,surface_bg,surface_alt_bg,border,border_strong,text_color,text_muted,primary_color,primary_hover,primary_pressed,primary_soft,button_text_color,label_color,tab_active_bg,tab_inactive_bg,table_row_bg,table_row_alt_bg,table_selected_bg,table_selected_border,table_header_bg,created_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
         ON CONFLICT(name) DO UPDATE SET owner_username=excluded.owner_username,page_bg=excluded.page_bg,surface_bg=excluded.surface_bg,surface_alt_bg=excluded.surface_alt_bg,border=excluded.border,border_strong=excluded.border_strong,text_color=excluded.text_color,text_muted=excluded.text_muted,primary_color=excluded.primary_color,primary_hover=excluded.primary_hover,primary_pressed=excluded.primary_pressed,primary_soft=excluded.primary_soft,button_text_color=excluded.button_text_color,label_color=excluded.label_color,tab_active_bg=excluded.tab_active_bg,tab_inactive_bg=excluded.tab_inactive_bg,table_row_bg=excluded.table_row_bg,table_row_alt_bg=excluded.table_row_alt_bg,table_selected_bg=excluded.table_selected_bg,table_selected_border=excluded.table_selected_border,table_header_bg=excluded.table_header_bg,created_at=excluded.created_at",
        rusqlite::params![name, owner, g(style.get_page_bg()), g(style.get_surface_bg()), g(style.get_surface_alt_bg()), g(style.get_border()), g(style.get_border_strong()), g(style.get_text()), g(style.get_text_muted()), g(style.get_primary()), g(style.get_primary_hover()), g(style.get_primary_pressed()), g(style.get_primary_soft()), g(style.get_button_text_color()), g(style.get_label_color()), g(style.get_tab_active_bg()), g(style.get_tab_inactive_bg()), g(style.get_table_row_bg()), g(style.get_table_row_alt_bg()), g(style.get_table_selected_bg()), g(style.get_table_selected_border()), g(style.get_table_header_bg()), now],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

fn delete_named_theme(ui: &MainWindow, name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() { return Err("Tema adı boş".into()); }
    let db_path = resolve_db_path();
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    ensure_ui_themes_table(&conn)?;
    let current = ui.get_current_user().to_string();
    let is_admin = ui.get_can_manage_users();
    if is_builtin_theme(name) {
        if !is_admin { return Err("Varsayılan temalar yalnızca admin tarafından silinebilir".into()); }
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        conn.execute("INSERT OR REPLACE INTO hidden_themes(name, hidden_by, hidden_at) VALUES(?1,?2,?3)", rusqlite::params![name, current, now]).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let owner: Option<String> = conn.query_row("SELECT owner_username FROM ui_themes WHERE name=?1", rusqlite::params![name], |r| r.get(0)).ok();
    let Some(owner) = owner else { return Err("Tema bulunamadı".into()); };
    if current != owner && !is_admin { return Err("Bu temayı yalnız oluşturan kullanıcı veya admin silebilir".into()); }
    conn.execute("DELETE FROM ui_themes WHERE name=?1", rusqlite::params![name]).map_err(|e| e.to_string())?;
    Ok(())
}

fn apply_theme_preset(ui: &MainWindow, name: &str) {
    let name = normalize_theme_name(name);
    let style = ui.global::<UiStyle>();
    let set = |hex: &str| -> slint::Brush {
        parse_hex_color(hex).map(slint::Brush::from).unwrap_or_else(|| slint::Brush::from(slint::Color::from_rgb_u8(0x33,0x41,0x55)))
    };
    match name {
        "Okyanus Mavisi" => {
            style.set_page_bg(set("#EAF2F8"));
            style.set_surface_bg(set("#F7FBFF"));
            style.set_surface_alt_bg(set("#EDF4FA"));
            style.set_border(set("#C5D9EA"));
            style.set_border_strong(set("#8FB3D1"));
            style.set_text(set("#16324A"));
            style.set_text_muted(set("#3E5C76"));
            style.set_primary(set("#1D6FA3"));
            style.set_primary_hover(set("#2A84BD"));
            style.set_primary_pressed(set("#155D8A"));
            style.set_primary_soft(set("#D9ECF8"));
            style.set_button_text_color(set("#134B73"));
            style.set_label_color(set("#2F4F66"));
            style.set_tab_active_bg(set("#1D6FA3"));
            style.set_tab_inactive_bg(set("#CFE5F5"));
            style.set_table_row_bg(set("#F7FBFF"));
            style.set_table_row_alt_bg(set("#EDF5FB"));
            style.set_table_selected_bg(set("#B9D7EE"));
            style.set_table_selected_border(set("#7FB4DA"));
            style.set_table_header_bg(set("#DCEBF6"));
        }
        "Gül Kurusu" => {
            style.set_page_bg(set("#FAF1F3"));
            style.set_surface_bg(set("#FFF9FA"));
            style.set_surface_alt_bg(set("#F8EFF1"));
            style.set_border(set("#E8D2D8"));
            style.set_border_strong(set("#D3AEB9"));
            style.set_text(set("#4A2E35"));
            style.set_text_muted(set("#7A5A63"));
            style.set_primary(set("#C96B85"));
            style.set_primary_hover(set("#D88399"));
            style.set_primary_pressed(set("#B25772"));
            style.set_primary_soft(set("#F7E3E8"));
            style.set_button_text_color(set("#8E3F5B"));
            style.set_label_color(set("#6B4A55"));
            style.set_tab_active_bg(set("#C96B85"));
            style.set_tab_inactive_bg(set("#F2D9E1"));
            style.set_table_row_bg(set("#FFF9FA"));
            style.set_table_row_alt_bg(set("#FBEFF2"));
            style.set_table_selected_bg(set("#EBC3CF"));
            style.set_table_selected_border(set("#D8A7B6"));
            style.set_table_header_bg(set("#F3E3E8"));
        }
        "Koyu Gece" => {
            style.set_page_bg(set("#1B2430"));
            style.set_surface_bg(set("#243041"));
            style.set_surface_alt_bg(set("#202B3A"));
            style.set_border(set("#3A4A5E"));
            style.set_border_strong(set("#5A6E86"));
            style.set_text(set("#E6EDF5"));
            style.set_text_muted(set("#B7C5D6"));
            style.set_primary(set("#4C8DFF"));
            style.set_primary_hover(set("#6AA2FF"));
            style.set_primary_pressed(set("#2F6FE0"));
            style.set_primary_soft(set("#2D3E57"));
            style.set_button_text_color(set("#DCEBFF"));
            style.set_label_color(set("#D3DEEA"));
            style.set_tab_active_bg(set("#3B82F6"));
            style.set_tab_inactive_bg(set("#33485F"));
            style.set_table_row_bg(set("#243041"));
            style.set_table_row_alt_bg(set("#2B394C"));
            style.set_table_selected_bg(set("#445D79"));
            style.set_table_selected_border(set("#6AA2FF"));
            style.set_table_header_bg(set("#2C3A4D"));
        }
        "Orman Yeşili" => {
            style.set_page_bg(set("#1E2A24"));
            style.set_surface_bg(set("#27352D"));
            style.set_surface_alt_bg(set("#223029"));
            style.set_border(set("#3E5448"));
            style.set_border_strong(set("#5F7A6B"));
            style.set_text(set("#E8F1EC"));
            style.set_text_muted(set("#C1D3C9"));
            style.set_primary(set("#4FAE7B"));
            style.set_primary_hover(set("#67C08F"));
            style.set_primary_pressed(set("#3D9165"));
            style.set_primary_soft(set("#30463B"));
            style.set_button_text_color(set("#DFF5E9"));
            style.set_label_color(set("#D3E5DA"));
            style.set_tab_active_bg(set("#3F9D6E"));
            style.set_tab_inactive_bg(set("#3A4F44"));
            style.set_table_row_bg(set("#27352D"));
            style.set_table_row_alt_bg(set("#2F3F36"));
            style.set_table_selected_bg(set("#476A58"));
            style.set_table_selected_border(set("#7BC9A1"));
            style.set_table_header_bg(set("#314238"));
        }
        _ => { // "Açık Klasik" / default
            style.set_page_bg(set("#EDF1F5"));
            style.set_surface_bg(set("#FFFFFF"));
            style.set_surface_alt_bg(set("#F1F5F9"));
            style.set_border(set("#CBD5E1"));
            style.set_border_strong(set("#94A3B8"));
            style.set_text(set("#1E293B"));
            style.set_text_muted(set("#475569"));
            style.set_primary(set("#2563EB"));
            style.set_primary_hover(set("#3B82F6"));
            style.set_primary_pressed(set("#1D4ED8"));
            style.set_primary_soft(set("#DBEAFE"));
            style.set_button_text_color(set("#1E3A8A"));
            style.set_label_color(set("#334155"));
            style.set_tab_active_bg(set("#2563EB"));
            style.set_tab_inactive_bg(set("#BFDBFE"));
            style.set_table_row_bg(set("#FFFFFF"));
            style.set_table_row_alt_bg(set("#EEF2F7"));
            style.set_table_selected_bg(set("#AFCBFF"));
            style.set_table_selected_border(set("#60A5FA"));
            style.set_table_header_bg(set("#E2E8F0"));
        }
    }
    ui.set_ui_theme_name(name.into());
}
fn main() -> Result<(), slint::PlatformError> {
    // Masaüstü parite hedefi için öntanımlı olarak winit + software renderer kullan.
    // GL/femtovg arka ucunda ekran görüntüsü/uzak masaüstü araçları pencereden
    // kare okuduğunda klavye kaynaklı ilk kapanış karesi bazen bir sonraki fare
    // olayına kadar gecikiyordu (ESC ile kapanan ekran görsel olarak açık kalıyordu).
    // Software renderer bu ortamlarda da anında ve deterministik çiziyor.
    // SLINT_BACKEND açıkça verilirse kullanıcı seçimine dokunma.
    if std::env::var_os("SLINT_BACKEND").is_none() {
        let _ = slint::BackendSelector::new()
            .renderer_name("software".into())
            .select();
    }
    let ui = MainWindow::new()?;

    // Tüm sekmesi tarih filtresi varsayılanı: bugün -6 ay … +6 ay (Python paritesi).
    {
        let today = chrono::Local::now().date_naive();
        let start = today
            .checked_sub_months(chrono::Months::new(6))
            .unwrap_or(today - chrono::Duration::days(182));
        let end = today
            .checked_add_months(chrono::Months::new(6))
            .unwrap_or(today + chrono::Duration::days(182));
        ui.set_list_date_start(start.format("%d.%m.%Y").to_string().into());
        ui.set_list_date_end(end.format("%d.%m.%Y").to_string().into());
    }

    // Presence heartbeat (Python presence_touch muadili, 30 sn).
    let presence_timer = slint::Timer::default();
    presence_timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_secs(30),
        || presence_touch(),
    );

    let cache: Rc<RefCell<Vec<TenderRow>>> = Rc::new(RefCell::new(Vec::new()));
    let bulk_records: Rc<RefCell<Vec<BulkRecord>>> = Rc::new(RefCell::new(Vec::new()));
    let tum_sel: Rc<RefCell<TumSelection>> = Rc::new(RefCell::new(TumSelection::default()));
    let tender_pick_groups: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));

    // load-data
    let ui_weak_load = ui.as_weak();
    let cache_load = cache.clone();
    let tum_sel_load = tum_sel.clone();
    ui.on_load_data(move || {
        let Some(ui) = ui_weak_load.upgrade() else { return; };
        match load_all_rows() {
            Ok(vec) => {
                let n = vec.len();
                *cache_load.borrow_mut() = vec.clone();
                // Yeni veri yüklemesi (sekme değişimi, düzenleme sonrası vb.)
                // seçimi sıfırlar; Python refresh_data davranışı.
                *tum_sel_load.borrow_mut() = TumSelection::default();
                ui.set_tum_selected_count(0);

                let active_tab = ui.get_active_tab();
                let is_tum = active_tab == 1;
                // Her sekme kendi firma/ihale seçenekleri ve seçimini korur.
                let (firma_sel, tender_sel) = if active_tab == 0 || is_tum {
                    rebuild_tab_filter_options(&ui, &vec, active_tab)
                } else {
                    (
                        selected_option(&ui.get_guncel_firm_options(), ui.get_guncel_firm_filter_index()),
                        selected_option(&ui.get_guncel_tender_options(), ui.get_guncel_tender_filter_index()),
                    )
                };

                let filter = if is_tum { ui.get_tum_filter_text().to_string() } else { ui.get_guncel_filter_text().to_string() };
                let sort_field = if is_tum { -1 } else { ui.get_sort_field() };
                let active_only = active_tab == 0 && !ui.get_show_all_active();
                let step = if is_tum {
                    StepFilters::default()
                } else {
                    StepFilters { ambar: ui.get_stepf_ambar(), heyet: ui.get_stepf_heyet(), test_basladi: ui.get_stepf_test_basladi(), test_sonucu: ui.get_stepf_test_sonucu(), kabul_imza: ui.get_stepf_kabul_imza(), kabul: ui.get_stepf_kabul(), fatura: ui.get_stepf_fatura(), odeme: ui.get_stepf_odeme() }
                };
                let status_filter = if is_tum { ui.get_list_status_filter() } else { 0 };
                let date = DateFilter {
                    enabled: is_tum && ui.get_list_date_filter(),
                    field: ui.get_list_date_field(),
                    start: ui.get_list_date_start().to_string(),
                    end: ui.get_list_date_end().to_string(),
                };
                let mut filtered = apply_filter_sort(&vec, &filter, sort_field, active_only, &firma_sel, &tender_sel, step, status_filter, &date);
                if is_tum {
                    sort_tum_rows(&mut filtered, ui.get_tum_sort_col(), ui.get_tum_sort_desc());
                }
                if active_tab == 0 {
                    let limit = ui.get_card_filter_limit();
                    if limit > 0 {
                        filtered.truncate(limit as usize);
                    }
                }
                let fn_ = filtered.len();
                if is_tum {
                    let sel = tum_sel_load.borrow();
                    mark_tum_selection(&sel, &mut filtered);
                }
                let (sc, stotal, soverdue, ssoon) = compute_list_summary(&filtered);
                let model = slint::ModelRc::new(slint::VecModel::from(filtered));
                ui.set_summary_count(sc.to_string().into());
                ui.set_summary_total(format!("{} TL", fmt_money(stotal)).into());
                ui.set_summary_overdue(soverdue.to_string().into());
                ui.set_summary_soon(ssoon.to_string().into());
                ui.set_status(format!("{} / {} kayıt yüklendi [{}]", fn_, n, resolve_db_path()).into());
                ui.set_rows(model);
                // also refresh tender summaries
                let status_filter = ui.get_tender_status_filter();
                let tfilter = ui.get_tender_filter().to_string();
                if let Ok((trows, total, remaining)) = load_tender_summaries(status_filter, &tfilter) {
                    ui.set_tender_rows(slint::ModelRc::new(slint::VecModel::from(trows)));
                    ui.set_total_label(format!("GENEL TOPLAM: {} TL", fmt_money(total)).into());
                    ui.set_remaining_label(format!("KALAN TOPLAM: {} TL", fmt_money(remaining)).into());
                }
            }
            Err(e) => {
                ui.set_status(format!("HATA: {}", e).into());
            }
        }
    });

    // apply-filter
    let ui_weak_filter = ui.as_weak();
    let cache_filter = cache.clone();
    let tum_sel_filter = tum_sel.clone();
    ui.on_apply_filter(move || {
        let Some(ui) = ui_weak_filter.upgrade() else { return; };
        let all = cache_filter.borrow().clone();
        let n = all.len();
        let active_tab = ui.get_active_tab();
        let is_tum = active_tab == 1;
        // Her sekme yalnız kendi firma/ihale seçenek ve seçimini kullanır.
        let (firma_sel, tender_sel) = if active_tab == 0 || is_tum {
            rebuild_tab_filter_options(&ui, &all, active_tab)
        } else {
            (
                selected_option(&ui.get_guncel_firm_options(), ui.get_guncel_firm_filter_index()),
                selected_option(&ui.get_guncel_tender_options(), ui.get_guncel_tender_filter_index()),
            )
        };

        let filter = if is_tum { ui.get_tum_filter_text().to_string() } else { ui.get_guncel_filter_text().to_string() };
        let sort_field = if is_tum { -1 } else { ui.get_sort_field() };
        let active_only = active_tab == 0 && !ui.get_show_all_active();
        let step = if is_tum {
            StepFilters::default()
        } else {
            StepFilters { ambar: ui.get_stepf_ambar(), heyet: ui.get_stepf_heyet(), test_basladi: ui.get_stepf_test_basladi(), test_sonucu: ui.get_stepf_test_sonucu(), kabul_imza: ui.get_stepf_kabul_imza(), kabul: ui.get_stepf_kabul(), fatura: ui.get_stepf_fatura(), odeme: ui.get_stepf_odeme() }
        };
        let status_filter = if is_tum { ui.get_list_status_filter() } else { 0 };
        let date = DateFilter {
            enabled: is_tum && ui.get_list_date_filter(),
            field: ui.get_list_date_field(),
            start: ui.get_list_date_start().to_string(),
            end: ui.get_list_date_end().to_string(),
        };
        let mut filtered = apply_filter_sort(&all, &filter, sort_field, active_only, &firma_sel, &tender_sel, step, status_filter, &date);
        if is_tum {
            sort_tum_rows(&mut filtered, ui.get_tum_sort_col(), ui.get_tum_sort_desc());
        }
        if active_tab == 0 {
            // Güncel sayfa: ödeme belgesi oluşturuldu (s_odeme) işaretli kayıtlar gösterilmez.
            // Her sözleşme (IKN + Yüklenici Firma) için s_odeme işaretli olmayan ilk 2 kayıt gösterilir.
            filtered.retain(|r| !r.s_odeme);
            filtered = limit_rows_per_tender(filtered, 2);
        }
        let fn_ = filtered.len();
        if is_tum {
            let mut sel = tum_sel_filter.borrow_mut();
            prune_tum_selection(&mut sel, &filtered);
            mark_tum_selection(&sel, &mut filtered);
            ui.set_tum_selected_count(sel.selected.len() as i32);
        }
        let (sc, stotal, soverdue, ssoon) = compute_list_summary(&filtered);
        let model = slint::ModelRc::new(slint::VecModel::from(filtered));
        ui.set_summary_count(sc.to_string().into());
        ui.set_summary_total(format!("{} TL", fmt_money(stotal)).into());
        ui.set_summary_overdue(soverdue.to_string().into());
        ui.set_summary_soon(ssoon.to_string().into());
        ui.set_status(format!("{} / {} kayıt", fn_, n).into());
        ui.set_rows(model);
    });

    // select-all-visible-tum callback
    let ui_weak_sel_all = ui.as_weak();
    let tum_sel_all = tum_sel.clone();
    ui.on_select_all_visible_tum(move || {
        let Some(ui) = ui_weak_sel_all.upgrade() else { return; };
        let model = ui.get_rows();
        let mut rows: Vec<TenderRow> = model_to_vec(&model);
        let mut sel = tum_sel_all.borrow_mut();
        sel.selected = rows.iter().map(|r| r.rowid).collect();
        sel.anchor = rows.last().map(|r| r.rowid).unwrap_or(0);
        mark_tum_selection(&sel, &mut rows);
        let count = sel.selected.len() as i32;
        ui.set_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        ui.set_tum_selected_count(count);
    });

    let ui_weak_clear_sel = ui.as_weak();
    let tum_sel_clear = tum_sel.clone();
    ui.on_clear_tum_selection(move || {
        let Some(ui) = ui_weak_clear_sel.upgrade() else { return; };
        let model = ui.get_rows();
        let mut rows: Vec<TenderRow> = model_to_vec(&model);
        let mut sel = tum_sel_clear.borrow_mut();
        sel.selected.clear();
        sel.anchor = 0;
        mark_tum_selection(&sel, &mut rows);
        ui.set_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        ui.set_tum_selected_count(0);
    });

    // refresh-tum-table callback - re-apply filter for Tüm tab when column visibility changes
    let ui_weak_refresh_tum = ui.as_weak();
    let cache_refresh = cache.clone();
    let tum_sel_refresh = tum_sel.clone();
    ui.on_refresh_tum_table(move || {
        let Some(ui) = ui_weak_refresh_tum.upgrade() else { return; };
        // Only refresh if we're on the Tüm tab (active-tab == 1)
        if ui.get_active_tab() != 1 {
            return;
        }
        let all = cache_refresh.borrow().clone();
        // Tüm sekmesi kendi filtre durumunu kullanır (Güncel'den bağımsız).
        let filter = ui.get_tum_filter_text().to_string();
        let firma_sel = selected_option(&ui.get_tum_firm_options(), ui.get_tum_firm_filter_index());
        let tender_sel = selected_option(&ui.get_tum_tender_options(), ui.get_tum_tender_filter_index());
        let sort_field = -1; // Tüm tab doesn't use sort_field in the same way
        let active_only = false; // Tüm tab shows all
        let step = StepFilters::default(); // No step filter in Tüm tab
        let status_filter = ui.get_list_status_filter();
        let date = DateFilter {
            enabled: ui.get_list_date_filter(),
            field: ui.get_list_date_field(),
            start: ui.get_list_date_start().to_string(),
            end: ui.get_list_date_end().to_string(),
        };
        let mut filtered = apply_filter_sort(&all, &filter, sort_field, active_only, &firma_sel, &tender_sel, step, status_filter, &date);
        sort_tum_rows(&mut filtered, ui.get_tum_sort_col(), ui.get_tum_sort_desc());
        let mut sel = tum_sel_refresh.borrow_mut();
        prune_tum_selection(&mut sel, &filtered);
        mark_tum_selection(&sel, &mut filtered);
        ui.set_tum_selected_count(sel.selected.len() as i32);
        let (sc, stotal, soverdue, ssoon) = compute_list_summary(&filtered);
        let model = slint::ModelRc::new(slint::VecModel::from(filtered));
        ui.set_summary_count(sc.to_string().into());
        ui.set_summary_total(format!("{} TL", fmt_money(stotal)).into());
        ui.set_summary_overdue(soverdue.to_string().into());
        ui.set_summary_soon(ssoon.to_string().into());
        ui.set_rows(model);
    });

    // Tüm sekmesi satır seçimi: düz tık tekli, CTRL tık tek tek ekle/çıkar,
    // SHIFT tık anchor ile tıklanan satır arasındaki aralığı seçer.
    let ui_weak_tsel = ui.as_weak();
    let tum_sel_click = tum_sel.clone();
    ui.on_tum_select_row(move |rowid, ctrl, shift| {
        let Some(ui) = ui_weak_tsel.upgrade() else { return; };
        if ui.get_active_tab() != 1 {
            return;
        }
        let visible = visible_tum_rowids(&ui);
        if !visible.contains(&rowid) {
            return;
        }
        {
            let mut sel = tum_sel_click.borrow_mut();
            if shift {
                let anchor = if sel.anchor != 0 && visible.contains(&sel.anchor) {
                    sel.anchor
                } else {
                    rowid
                };
                let ai = visible.iter().position(|x| *x == anchor).unwrap_or(0);
                let bi = visible.iter().position(|x| *x == rowid).unwrap_or(0);
                let (lo, hi) = if ai <= bi { (ai, bi) } else { (bi, ai) };
                if ctrl {
                    for id in &visible[lo..=hi] {
                        if !sel.selected.contains(id) {
                            sel.selected.push(*id);
                        }
                    }
                } else {
                    sel.selected = visible[lo..=hi].to_vec();
                }
                if sel.anchor == 0 {
                    sel.anchor = anchor;
                }
            } else if ctrl {
                if let Some(pos) = sel.selected.iter().position(|x| *x == rowid) {
                    sel.selected.remove(pos);
                } else {
                    sel.selected.push(rowid);
                }
                sel.anchor = rowid;
            } else {
                sel.selected.clear();
                sel.selected.push(rowid);
                sel.anchor = rowid;
            }
        }
        ui.invoke_apply_filter();
    });

    // Sağ tık: tıklanan satır seçili değilse seçimi yalnız o satıra indir.
    let ui_weak_tctx = ui.as_weak();
    let tum_sel_ctx = tum_sel.clone();
    ui.on_tum_context_select(move |rowid| {
        let Some(ui) = ui_weak_tctx.upgrade() else { return; };
        if ui.get_active_tab() != 1 {
            return;
        }
        let needs_select = {
            let sel = tum_sel_ctx.borrow();
            !sel.selected.contains(&rowid)
        };
        if needs_select {
            let mut sel = tum_sel_ctx.borrow_mut();
            sel.selected.clear();
            sel.selected.push(rowid);
            sel.anchor = rowid;
            drop(sel);
            ui.invoke_apply_filter();
        }
    });

    // load-tenders (Sözleşme Bilgileri tab)
    let ui_weak_t = ui.as_weak();
    ui.on_load_tenders(move || {
        let Some(ui) = ui_weak_t.upgrade() else { return; };
        let status_filter = ui.get_tender_status_filter();
        let filter = ui.get_tender_filter().to_string();
        match load_tender_summaries(status_filter, &filter) {
            Ok((mut rows, total, remaining)) => {
                if ui.get_tender_sort_col() >= 0 {
                    sort_tender_summary_rows(&mut rows, ui.get_tender_sort_col(), ui.get_tender_sort_desc());
                }
                let n = rows.len();
                ui.set_tender_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
                ui.set_total_label(format!("GENEL TOPLAM: {} TL", fmt_money(total)).into());
                ui.set_remaining_label(format!("KALAN TOPLAM: {} TL", fmt_money(remaining)).into());
                ui.set_status(format!("{} sözleşme", n).into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // select-tender
    let ui_weak_sel_t = ui.as_weak();
    ui.on_select_tender(move |ikn, firma| {
        let Some(ui) = ui_weak_sel_t.upgrade() else { return; };
        let ikn_s = ikn.to_string();
        let firma_s = firma.to_string();
        ui.set_selected_ikn(ikn.clone());
        ui.set_selected_firma(firma.clone());
        match load_parts_for(&ikn_s, &firma_s) {
            Ok((mut parts, pending)) => {
                if ui.get_part_sort_col() >= 0 {
                    sort_part_rows(&mut parts, ui.get_part_sort_col(), ui.get_part_sort_desc());
                }
                let n = parts.len();
                ui.set_part_rows(slint::ModelRc::new(slint::VecModel::from(parts)));
                ui.set_detail_total_label(format!("Seçili Sözleşmede Bekleyen Alacak: {} TL", fmt_money(pending)).into());
                ui.set_status(format!("{} parti", n).into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // delete-row
    let ui_weak_del = ui.as_weak();
    ui.on_delete_row(move |rowid| {
        let Some(ui) = ui_weak_del.upgrade() else { return; };
        if !ui.get_can_delete() {
            ui.set_status("Bu işlem için admin yetkisi gerekli".into());
            return;
        }
        let db_path = resolve_db_path();
        let mut log_ctx = (String::new(), String::new(), String::new());
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            log_ctx = conn
                .query_row(
                    "SELECT \"IKN\", \"Yuklenici Firma\", \"Parti No\" FROM data WHERE rowid=?1",
                    rusqlite::params![rowid],
                    |r| {
                        Ok((
                            value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                        ))
                    },
                )
                .unwrap_or_else(|_| (String::new(), String::new(), String::new()));
            conn.execute("DELETE FROM data WHERE rowid=?1", [rowid]).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Kayıt Silme",
                    &format!("RowID: {} | IKN: {} | Firma: {} | Parti: {}", rowid, log_ctx.0, log_ctx.1, log_ctx.2),
                );
                ui.set_status("Kayıt silindi".into());
                ui.invoke_load_data();
                let ikn = ui.get_selected_ikn().to_string();
                let firma = ui.get_selected_firma().to_string();
                if !ikn.is_empty() {
                    if let Ok((parts,pending)) = load_parts_for(&ikn,&firma) {
                        ui.set_part_rows(slint::ModelRc::new(slint::VecModel::from(parts)));
                        ui.set_detail_total_label(format!("Seçili Sözleşmede Bekleyen Alacak: {} TL", fmt_money(pending)).into());
                    }
                }
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // confirm-delete: Tüm/Sözleşme listesindeki Sil düğmesi → Python delete_row diyaloğu
    let ui_weak_conf_del = ui.as_weak();
    ui.on_confirm_delete(move |rowid| {
        let Some(ui) = ui_weak_conf_del.upgrade() else { return; };
        if !ui.get_can_delete() {
            ui.set_status("Bu işlem için admin yetkisi gerekli".into());
            return;
        }
        let db_path = resolve_db_path();
        let mut ctx = (String::new(), String::new(), String::new());
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            ctx = conn
                .query_row(
                    "SELECT \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\" FROM data WHERE rowid=?1",
                    rusqlite::params![rowid],
                    |r| {
                        Ok((
                            value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                        ))
                    },
                )
                .unwrap_or_else(|_| (String::new(), String::new(), String::new()));
        }
        ui.set_confirm_delete_rowid(rowid);
        ui.set_delete_multi(false);
        ui.set_delete_ikn(ctx.0.into());
        ui.set_delete_firma(ctx.1.into());
        ui.set_delete_ihale(ctx.2.into());
        ui.set_delete_step(0);
        ui.set_confirm_delete_open(true);
    });

    // confirm-delete-selected: Tüm sekmesi sağ tık → "Seçili Parti Verilerini Sil"
    let ui_weak_conf_del_sel = ui.as_weak();
    let tum_sel_del = tum_sel.clone();
    ui.on_confirm_delete_selected(move || {
        let Some(ui) = ui_weak_conf_del_sel.upgrade() else { return; };
        if !ui.get_can_delete() {
            ui.set_status("Bu işlem için admin yetkisi gerekli".into());
            return;
        }
        let ids = {
            let sel = tum_sel_del.borrow();
            ordered_tum_selected(&ui, &sel)
        };
        if ids.is_empty() {
            ui.set_status("Silinecek seçili kayıt yok".into());
            return;
        }
        let joined = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
        ui.set_delete_selected_rowids(joined.into());
        ui.set_delete_multi_count(ids.len() as i32);
        ui.set_delete_multi(true);
        ui.set_delete_step(0);
        ui.set_confirm_delete_open(true);
    });

    // delete-selected-rows: çoklu seçimde onaylanan parti kayıtlarını siler.
    let ui_weak_del_sel = ui.as_weak();
    ui.on_delete_selected_rows(move || {
        let Some(ui) = ui_weak_del_sel.upgrade() else { return; };
        if !ui.get_can_delete() {
            ui.set_status("Bu işlem için admin yetkisi gerekli".into());
            return;
        }
        let rowids_str = ui.get_delete_selected_rowids().to_string();
        let targets: Vec<i64> = rowids_str
            .split(',')
            .filter_map(|x| x.trim().parse::<i64>().ok())
            .collect();
        if targets.is_empty() {
            ui.set_status("Silinecek seçili kayıt yok".into());
            return;
        }
        let db_path = resolve_db_path();
        let user = ui.get_current_user().to_string();
        let result = (|| -> Result<Vec<(i64, String, String, String)>, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|e| e.to_string())?;
            let mut deleted = Vec::new();
            for rid in &targets {
                let ctx = conn
                    .query_row(
                        "SELECT \"IKN\", \"Yuklenici Firma\", \"Parti No\" FROM data WHERE rowid=?1",
                        [rid],
                        |r| {
                            Ok((
                                value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                            ))
                        },
                    )
                    .ok();
                let Some((ikn, firma, parti)) = ctx else { continue; };
                let n = conn
                    .execute("DELETE FROM data WHERE rowid=?1", [rid])
                    .map_err(|e| e.to_string())?;
                if n > 0 {
                    deleted.push((*rid, ikn, firma, parti));
                }
            }
            Ok(deleted)
        })();
        match result {
            Ok(deleted) => {
                for (rid, ikn, firma, parti) in &deleted {
                    log_action(
                        &user,
                        "Parti Silme",
                        &format!("ID: {} | IKN: {} | Firma: {} | Parti: {}", rid, ikn, firma, parti),
                    );
                }
                ui.set_confirm_delete_open(false);
                ui.set_delete_multi(false);
                ui.set_delete_step(0);
                ui.set_status(format!("Toplam {} parti silindi.", deleted.len()).into());
                ui.invoke_load_data();
                let ikn = ui.get_selected_ikn().to_string();
                let firma = ui.get_selected_firma().to_string();
                if !ikn.is_empty() {
                    if let Ok((parts, pending)) = load_parts_for(&ikn, &firma) {
                        ui.set_part_rows(slint::ModelRc::new(slint::VecModel::from(parts)));
                        ui.set_detail_total_label(
                            format!("Seçili Sözleşmede Bekleyen Alacak: {} TL", fmt_money(pending)).into(),
                        );
                    }
                }
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // delete-tender-group: "Tüm İhaleyi Sil (İş Bilgileri)" (Python delete_tender_group paritesi)
    let ui_weak_del_group = ui.as_weak();
    ui.on_delete_tender_group(move |ikn, firma| {
        let Some(ui) = ui_weak_del_group.upgrade() else { return; };
        if !ui.get_can_delete() {
            ui.set_status("Bu işlem için admin yetkisi gerekli".into());
            return;
        }
        let ikn_s = ikn.to_string();
        let firma_s = firma.to_string();
        let db_path = resolve_db_path();
        let result = (|| -> Result<usize, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let n = conn
                .execute(
                    "DELETE FROM data WHERE \"IKN\" = ?1 AND \"Yuklenici Firma\" = ?2",
                    rusqlite::params![ikn_s, firma_s],
                )
                .map_err(|e| e.to_string())?;
            Ok(n)
        })();
        match result {
            Ok(count) => {
                log_action(
                    &ui.get_current_user(),
                    "Toplu Silme",
                    &format!("IKN: {}, Firma: {}, Silinen: {}", ikn_s, firma_s, count),
                );
                ui.set_status(format!("Toplam {} adet kayıt silindi.", count).into());
                ui.invoke_load_data();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // quick status (Güncel hızlı durum güncelle)
    let ui_weak_qo = ui.as_weak();
    let cache_qo = cache.clone();
    ui.on_open_quick_status(move |rowid| {
        let Some(ui) = ui_weak_qo.upgrade() else { return; };
        let all = cache_qo.borrow();
        if let Some(r) = all.iter().find(|x| x.rowid == rowid) {
            ui.set_quick_rowid(rowid);
            ui.set_quick_title(format!("{} | {} | {} | Parti {}", r.ikn, r.firma, r.ihale, r.parti_no).into());
            ui.set_quick_ikn(r.ikn.clone().into());
            ui.set_quick_firma(r.firma.clone().into());
            ui.set_quick_ihale(r.ihale.clone().into());
            ui.set_quick_parti(r.parti_no.clone().into());
            ui.set_q_aciklama(r.aciklama.clone());
            let son_islem = if r.son_guncelleme.trim().is_empty() { "-" } else { r.son_guncelleme.as_str() };
            ui.set_q_son_islem(format!("💾 Son İşlem: {}", son_islem).into());
            ui.set_q_ambar(r.s_ambar);
            ui.set_q_heyet(r.s_heyet);
            ui.set_q_test_basladi(r.s_test_basladi);
            ui.set_q_test_lab(r.test_lab.clone());
            ui.set_q_test_sonuc_lab(r.test_sonuc_lab.clone());
            ui.set_q_test_sonucu(r.s_test_sonucu);
            ui.set_q_kabul_imza(r.s_kabul_imza);
            ui.set_q_kabul(r.s_kabul);
            ui.set_q_fatura(r.s_fatura);
            ui.set_q_odeme(r.s_odeme);
            ui.set_quick_editing(true);
        } else {
            ui.set_status("Kayıt bulunamadı (listeyi yenileyin)".into());
        }
    });

    let ui_weak_qc = ui.as_weak();
    ui.on_close_quick_status(move || {
        let Some(ui) = ui_weak_qc.upgrade() else { return; };
        ui.set_quick_editing(false);
        ui.set_quick_rowid(0);
    });

    let ui_weak_qs = ui.as_weak();
    ui.on_save_quick_status(move || {
        let Some(ui) = ui_weak_qs.upgrade() else { return; };
        let rowid = ui.get_quick_rowid();
        if rowid == 0 { return; }
        let vals = (
            if ui.get_q_ambar() { 1.0 } else { 0.0 },
            if ui.get_q_heyet() { 1.0 } else { 0.0 },
            if ui.get_q_test_basladi() { 1.0 } else { 0.0 },
            if ui.get_q_test_sonucu() { 1.0 } else { 0.0 },
            if ui.get_q_kabul_imza() { 1.0 } else { 0.0 },
            if ui.get_q_kabul() { 1.0 } else { 0.0 },
            if ui.get_q_fatura() { 1.0 } else { 0.0 },
            if ui.get_q_odeme() { 1.0 } else { 0.0 },
        );
        let db_path = resolve_db_path();
        let audit = format!(
            "Düzenleme: {} ({})",
            ui.get_current_user(),
            chrono::Local::now().format("%d.%m.%Y %H:%M")
        );
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let test_lab = ui.get_q_test_lab().trim().to_string();
            let test_sonuc_lab = ui.get_q_test_sonuc_lab().trim().to_string();
            let aciklama = ui.get_q_aciklama().trim().to_string();
            conn.execute(
                "UPDATE data SET \"Ambar teslimi gerceklesti\"=?1, \"Heyet Baskanina Haber Verildi\"=?2, \"Testler basladi\"=?3, \"Test sonuclari geldi\"=?4, \"Muayene - Kabul  Evragi imzada\"=?5, \"Kabul Yapildi\"=?6, \"Fatura Kesildi\"=?7, \"Odeme Emri Hazirlandi\"=?8, \"Testler Basladi Detay\"=?9, \"Test Sonuclari Geldi Detay\"=?10, \"Aciklama\"=?11, \"SonGuncelleme\"=?12 WHERE rowid=?13",
                rusqlite::params![vals.0, vals.1, vals.2, vals.3, vals.4, vals.5, vals.6, vals.7, test_lab, test_sonuc_lab, aciklama, audit, rowid],
            ).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                let (ikn, firma, _) = batch_context_for(rowid as i64)
                    .unwrap_or_else(|| (String::new(), String::new(), String::new()));
                log_action(
                    &ui.get_current_user(),
                    "Hızlı Durum",
                    &format!("RowID: {} | IKN: {} | Firma: {}", rowid, ikn, firma),
                );
                ui.set_quick_editing(false);
                ui.set_status(format!("Durum güncellendi (rowid={})", rowid).into());
                ui.invoke_load_data();
                // Takvim görünümündeyse gün/ay rozetleri ve özeti hemen yenile
                if ui.get_active_tab() == 2 {
                    let y = ui.get_cal_year();
                    let m = ui.get_cal_month();
                    let d = ui.get_cal_selected();
                    let query = ui.get_cal_search_text().to_string();
                    let days = cal_compute_days(y, m, &query);
                    ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
                    if d > 0 {
                        if let Ok(rows) = load_cal_day_rows(y, m, d, &query) {
                            ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
                        }
                    }
                    refresh_calendar_summary(&ui, y, m, &query);
                }
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    fn get_s(conn: &rusqlite::Connection, sql: &str, rowid: i32) -> String {
        conn.query_row(sql, [rowid], |r| r.get::<_, Option<rusqlite::types::Value>>(0))
            .ok()
            .flatten()
            .map(value_to_string)
            .unwrap_or_default()
    }
    fn get_f(conn: &rusqlite::Connection, sql: &str, rowid: i32) -> f64 {
        conn.query_row(sql, [rowid], |r| r.get::<_, Option<rusqlite::types::Value>>(0))
            .ok()
            .flatten()
            .map(value_to_f64)
            .unwrap_or(0.0)
    }

    // open-edit
    let ui_weak_open = ui.as_weak();
    ui.on_open_edit(move |rowid| {
        let Some(ui) = ui_weak_open.upgrade() else { return; };
        let db_path = resolve_db_path();
        let mut ikn_v = String::new();
        let mut firma_v = String::new();
        let mut ihale_v = String::new();
        let mut parti_v = String::new();
        let mut teslim_v = String::new();
        let mut tutar_v = String::new();
        let mut miktar_v = String::new();
        let mut teslim_ambari_v = String::new();
        let mut malzeme_v = String::new();
        let mut sozlesme_v = String::new();
        let mut ihale_tarihi_v = String::new();
        let mut ise_baslama_v = String::new();
        let mut teslim_suresi_v = String::new();
        let mut ihale_turu_v = String::new();
        let mut ihale_usulu_v = String::new();
        let mut yak_v = String::new();
        let mut cari_v = String::new();
        let mut proje_v = String::new();
        let mut kart_v = String::new();
        let mut aciklama_v = String::new();
        let mut son_guncelleme_v = String::new();
        let mut test_lab_v = String::new();
        let mut test_sonuc_lab_v = String::new();
        let mut ambar=false; let mut heyet=false; let mut test_b=false; let mut test_s=false; let mut kabul_r=false; let mut kabul=false; let mut fatura=false; let mut odeme=false;
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            ikn_v = get_s(&conn, "SELECT \"IKN\" FROM data WHERE rowid=?1", rowid);
            firma_v = get_s(&conn, "SELECT \"Yuklenici Firma\" FROM data WHERE rowid=?1", rowid);
            ihale_v = get_s(&conn, "SELECT \"Ihale Adi\" FROM data WHERE rowid=?1", rowid);
            parti_v = get_s(&conn, "SELECT \"Parti No\" FROM data WHERE rowid=?1", rowid);
            teslim_v = fmt_date(&get_s(&conn, "SELECT \"Parti Son Teslim Tarihi\" FROM data WHERE rowid=?1", rowid));
            let tutar_n = get_f(&conn, "SELECT \"Parti Tutari\" FROM data WHERE rowid=?1", rowid);
            tutar_v = fmt_money(tutar_n);
            let miktar_n = get_f(&conn, "SELECT \"Parti Miktari\" FROM data WHERE rowid=?1", rowid);
            miktar_v = if miktar_n == 0.0 { String::new() } else { fmt_number(miktar_n) };
            teslim_ambari_v = get_s(&conn, "SELECT \"Teslim Ambari\" FROM data WHERE rowid=?1", rowid);
            malzeme_v = get_s(&conn, "SELECT \"Malzeme Detayi\" FROM data WHERE rowid=?1", rowid);
            sozlesme_v = fmt_date(&get_s(&conn, "SELECT \"Sozlesme Tarihi\" FROM data WHERE rowid=?1", rowid));
            ihale_tarihi_v = fmt_date(&get_s(&conn, "SELECT \"Ihale Tarihi\" FROM data WHERE rowid=?1", rowid));
            ise_baslama_v = fmt_date(&get_s(&conn, "SELECT \"Ise Baslama Tarihi\" FROM data WHERE rowid=?1", rowid));
            teslim_suresi_v = get_s(&conn, "SELECT \"Parti Teslim Suresi\" FROM data WHERE rowid=?1", rowid);
            ihale_turu_v = get_s(&conn, "SELECT \"Ihale Turu\" FROM data WHERE rowid=?1", rowid);
            ihale_usulu_v = get_s(&conn, "SELECT \"Ihale Usulu\" FROM data WHERE rowid=?1", rowid);
            let yak_n = get_f(&conn, "SELECT \"Yak. Maliyet\" FROM data WHERE rowid=?1", rowid);
            yak_v = if yak_n == 0.0 { String::new() } else { fmt_money(yak_n) };
            cari_v = get_s(&conn, "SELECT \"Cari No\" FROM data WHERE rowid=?1", rowid);
            proje_v = get_s(&conn, "SELECT \"Proje No\" FROM data WHERE rowid=?1", rowid);
            kart_v = get_s(&conn, "SELECT \"Kart No\" FROM data WHERE rowid=?1", rowid);
            aciklama_v = get_s(&conn, "SELECT \"Aciklama\" FROM data WHERE rowid=?1", rowid);
            son_guncelleme_v = get_s(&conn, "SELECT \"SonGuncelleme\" FROM data WHERE rowid=?1", rowid);
            test_lab_v = get_s(&conn, "SELECT \"Testler Basladi Detay\" FROM data WHERE rowid=?1", rowid);
            test_sonuc_lab_v = get_s(&conn, "SELECT \"Test Sonuclari Geldi Detay\" FROM data WHERE rowid=?1", rowid);
            ambar = get_f(&conn, "SELECT \"Ambar teslimi gerceklesti\" FROM data WHERE rowid=?1", rowid) != 0.0;
            heyet = get_f(&conn, "SELECT \"Heyet Baskanina Haber Verildi\" FROM data WHERE rowid=?1", rowid) != 0.0;
            test_b = get_f(&conn, "SELECT \"Testler basladi\" FROM data WHERE rowid=?1", rowid) != 0.0;
            test_s = get_f(&conn, "SELECT \"Test sonuclari geldi\" FROM data WHERE rowid=?1", rowid) != 0.0;
            kabul_r = get_f(&conn, "SELECT \"Muayene - Kabul  Evragi imzada\" FROM data WHERE rowid=?1", rowid) != 0.0;
            kabul = get_f(&conn, "SELECT \"Kabul Yapildi\" FROM data WHERE rowid=?1", rowid) != 0.0;
            fatura = get_f(&conn, "SELECT \"Fatura Kesildi\" FROM data WHERE rowid=?1", rowid) != 0.0;
            odeme = get_f(&conn, "SELECT \"Odeme Emri Hazirlandi\" FROM data WHERE rowid=?1", rowid) != 0.0;
        }
        // Düzenleme penceresi açılır seçenekleri (DB: ihale_turu_list / ihale_usulu_list / ambarlar)
        let mut turu_opts = ihale_list_options("ihale_turu_list", "Ihale Turu");
        let turu_cur = ihale_turu_v.trim();
        if !turu_cur.is_empty() && !turu_opts.iter().any(|o| o.as_str() == turu_cur) {
            turu_opts.push(slint::SharedString::from(turu_cur));
        }
        ui.set_edit_ihale_turu_options(slint::ModelRc::new(slint::VecModel::from(turu_opts)));
        let mut usulu_opts = ihale_list_options("ihale_usulu_list", "Ihale Usulu");
        let usulu_cur = ihale_usulu_v.trim();
        if !usulu_cur.is_empty() && !usulu_opts.iter().any(|o| o.as_str() == usulu_cur) {
            usulu_opts.push(slint::SharedString::from(usulu_cur));
        }
        ui.set_edit_ihale_usulu_options(slint::ModelRc::new(slint::VecModel::from(usulu_opts)));
        let mut ambar_opts = ambar_names_from(std::path::Path::new(&db_path));
        let ambar_cur = teslim_ambari_v.trim();
        if !ambar_cur.is_empty() && !ambar_opts.iter().any(|o| o == ambar_cur) {
            ambar_opts.push(ambar_cur.to_string());
        }
        ui.set_edit_ambar_options(slint::ModelRc::new(slint::VecModel::from(
            ambar_opts.iter().map(|o| slint::SharedString::from(o.as_str())).collect::<Vec<_>>(),
        )));

        // Python EditDialog bilgi satırı (DB kaydı — işe başlama / teslim süresi)
        let mut info_line = String::new();
        if !ise_baslama_v.trim().is_empty() || !teslim_suresi_v.trim().is_empty() {
            let b = if ise_baslama_v.trim().is_empty() { "-".to_string() } else { fmt_date(&ise_baslama_v) };
            let sure = if teslim_suresi_v.trim().is_empty() { "-".to_string() } else { teslim_suresi_v.clone() };
            info_line = format!("💡 DB Kaydı — İşe Başlama: {} | Parti Teslim Süresi: {}", b, sure);
        }
        ui.set_edit_info_line(info_line.into());
        ui.set_edit_last_update(son_guncelleme_v.clone().into());
        ui.set_edit_tab(0);

        ui.set_edit_rowid(rowid);
        ui.set_edit_ikn(ikn_v.into());
        ui.set_edit_firma(firma_v.into());
        ui.set_edit_ihale(ihale_v.into());
        ui.set_edit_parti(parti_v.into());
        ui.set_edit_teslim(teslim_v.into());
        ui.set_edit_tutar(tutar_v.into());
        ui.set_edit_miktar(miktar_v.into());
        ui.set_edit_teslim_ambari(teslim_ambari_v.into());
        ui.set_edit_malzeme(malzeme_v.into());
        ui.set_edit_sozlesme_tarihi(sozlesme_v.into());
        ui.set_edit_ihale_tarihi(ihale_tarihi_v.into());
        ui.set_edit_ise_baslama(ise_baslama_v.into());
        ui.set_edit_teslim_suresi(teslim_suresi_v.into());
        ui.set_edit_ihale_turu(ihale_turu_v.into());
        ui.set_edit_ihale_usulu(ihale_usulu_v.into());
        ui.set_edit_yak_maliyet(yak_v.into());
        ui.set_edit_cari_no(cari_v.into());
        ui.set_edit_proje_no(proje_v.into());
        ui.set_edit_kart_no(kart_v.into());
        ui.set_edit_aciklama(aciklama_v.into());
        ui.set_edit_test_lab(test_lab_v.into());
        ui.set_edit_test_sonuc_lab(test_sonuc_lab_v.into());
        ui.set_edit_ambar(ambar);
        ui.set_edit_heyet_haber(heyet);
        ui.set_edit_test_basladi(test_b);
        ui.set_edit_test_sonuc(test_s);
        ui.set_edit_kabul_rapor(kabul_r);
        ui.set_edit_kabul_yapildi(kabul);
        ui.set_edit_fatura(fatura);
        ui.set_edit_odeme(odeme);
        // Güncel sekmesinden açıldıysa üst (ihale/firma) alanlar kilitli
        ui.set_edit_lock_header(ui.get_active_tab() == 0);
        ui.set_editing(true);
    });

    // recalc-edit-delivery (F5 in edit window)
    let ui_weak_recalc = ui.as_weak();
    ui.on_recalc_edit_delivery(move || {
        let Some(ui) = ui_weak_recalc.upgrade() else { return; };
        if !ui.get_editing() { return; }
        let ise_baslama = parse_date_opt("", ui.get_edit_ise_baslama().as_str()).ok().flatten();
        let teslim = parse_date_opt("", ui.get_edit_teslim().as_str()).ok().flatten();
        let sure = calc_teslim_suresi(ise_baslama, teslim);
        if sure.is_empty() {
            ui.set_status("Teslim süresi hesaplanamadı (İşe Başlama / Parti Teslim tarihi eksik veya geçersiz).".into());
        } else {
            ui.set_edit_teslim_suresi(sure.clone().into());
            ui.set_edit_info_line(format!("💡 DB Kaydı — İşe Başlama: {} | Parti Teslim Süresi: {}", ui.get_edit_ise_baslama(), sure).into());
            ui.set_status("Parti teslim süresi yeniden hesaplandı.".into());
        }
    });

    // recalc-all-delivery-durations (Ctrl+F5 on Tüm İhale ve Parti Bilgileri)
    let ui_weak_recalc_all = ui.as_weak();
    ui.on_recalc_all_delivery_durations(move || {
        let Some(ui) = ui_weak_recalc_all.upgrade() else { return; };
        let db_path = resolve_db_path();
        let user = ui.get_current_user().to_string();
        let result = (|| -> Result<(usize, usize), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let mut stmt = conn.prepare(r#"SELECT rowid, "Ise Baslama Tarihi", "Parti Son Teslim Tarihi", "Parti Teslim Suresi" FROM data"#).map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                    value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                    value_to_string(r.get::<_, rusqlite::types::Value>(3)?),
                ))
            }).map_err(|e| e.to_string())?;
            let mut updates: Vec<(i64, String)> = Vec::new();
            let mut seen = 0usize;
            for row in rows.flatten() {
                seen += 1;
                let (rowid, ise_baslama, teslim, old_sure) = row;
                let ise_opt = parse_date_opt("", &ise_baslama).ok().flatten();
                let teslim_opt = parse_date_opt("", &teslim).ok().flatten();
                let new_sure = calc_teslim_suresi(ise_opt, teslim_opt);
                if new_sure != old_sure.trim() {
                    updates.push((rowid, new_sure));
                }
            }
            let audit = format!("Teslim Süresi Yeniden Hesaplama: {} ({})", user, chrono::Local::now().format("%d.%m.%Y %H:%M"));
            for (rowid, sure) in &updates {
                conn.execute(r#"UPDATE data SET "Parti Teslim Suresi"=?1, "SonGuncelleme"=?2 WHERE rowid=?3"#, rusqlite::params![sure, audit, rowid]).map_err(|e| e.to_string())?;
            }
            Ok((seen, updates.len()))
        })();
        match result {
            Ok((seen, updated)) => {
                ui.set_status(format!("Teslim süreleri yeniden hesaplandı: {} kayıt incelendi, {} kayıt güncellendi.", seen, updated).into());
                ui.invoke_load_data();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // save-edit
    let ui_weak_save = ui.as_weak();
    ui.on_save_edit(move || {
        let Some(ui) = ui_weak_save.upgrade() else { return; };
        let rowid = ui.get_edit_rowid();
        let ikn = ui.get_edit_ikn().to_string();
        let firma = ui.get_edit_firma().to_string();
        let ihale = ui.get_edit_ihale().to_string();
        let parti = ui.get_edit_parti().to_string();
        let teslim = ui.get_edit_teslim().to_string();
        let tutar_str = ui.get_edit_tutar().to_string();
        let miktar_str = ui.get_edit_miktar().to_string();
        let teslim_ambari = ui.get_edit_teslim_ambari().to_string();
        let malzeme = ui.get_edit_malzeme().to_string();
        let sozlesme = ui.get_edit_sozlesme_tarihi().to_string();
        let ihale_tarihi = ui.get_edit_ihale_tarihi().to_string();
        let ise_baslama = ui.get_edit_ise_baslama().to_string();
        let teslim_suresi = ui.get_edit_teslim_suresi().to_string();
        let ihale_turu = ui.get_edit_ihale_turu().to_string();
        let ihale_usulu = ui.get_edit_ihale_usulu().to_string();
        let yak_str = ui.get_edit_yak_maliyet().to_string();
        let cari_no = ui.get_edit_cari_no().to_string();
        let proje_no = ui.get_edit_proje_no().to_string();
        let kart_no = ui.get_edit_kart_no().to_string();
        let test_lab = ui.get_edit_test_lab().to_string();
        let test_sonuc_lab = ui.get_edit_test_sonuc_lab().to_string();
        let aciklama = ui.get_edit_aciklama().to_string();
        let ambar = ui.get_edit_ambar();
        let heyet = ui.get_edit_heyet_haber();
        let test_b = ui.get_edit_test_basladi();
        let test_s = ui.get_edit_test_sonuc();
        let kabul_r = ui.get_edit_kabul_rapor();
        let kabul = ui.get_edit_kabul_yapildi();
        let fatura = ui.get_edit_fatura();
        let odeme = ui.get_edit_odeme();
        let parse_money = |s:String| -> Option<f64> { let t=s.replace('.', "").replace(',', ".").trim().to_string(); if t.is_empty(){None}else{t.parse().ok()} };
        let tutar = parse_money(tutar_str);
        let miktar = parse_money(miktar_str);
        let yak = parse_money(yak_str);

        // Python paritesi: zorunlu alanlar
        let mut eksik: Vec<&str> = Vec::new();
        if ikn.trim().is_empty() { eksik.push("IKN"); }
        if ihale.trim().is_empty() { eksik.push("İhale Adı"); }
        if firma.trim().is_empty() { eksik.push("Yüklenici Firma"); }
        if !eksik.is_empty() {
            ui.set_status(format!("Zorunlu alanlar boş: {}", eksik.join(", ")).into());
            return;
        }
        // Tarih formatı doğrulaması (boş alan serbest; GG.AA.YYYY veya YYYY-MM-DD)
        let d_sozlesme = match parse_date_opt("Sözleşme Tarihi", &sozlesme) { Ok(v) => v, Err(e) => { ui.set_status(e.into()); return; } };
        let d_ihale_tarihi = match parse_date_opt("İhale Tarihi", &ihale_tarihi) { Ok(v) => v, Err(e) => { ui.set_status(e.into()); return; } };
        let d_ise = match parse_date_opt("İşe Başlama Tarihi", &ise_baslama) { Ok(v) => v, Err(e) => { ui.set_status(e.into()); return; } };
        let d_teslim = match parse_date_opt("Parti Son Teslim Tarihi", &teslim) { Ok(v) => v, Err(e) => { ui.set_status(e.into()); return; } };
        let iso_of = |d: Option<chrono::NaiveDate>| d.map(|x| x.format("%Y-%m-%d").to_string()).unwrap_or_default();
        let sozlesme = iso_of(d_sozlesme);
        let ihale_tarihi = iso_of(d_ihale_tarihi);
        let ise_baslama = iso_of(d_ise);
        let teslim = iso_of(d_teslim);
        // Tarihlerden teslim süresini yeniden hesapla (tarih değiştiğinde arayüz/DB tutarlı kalsın)
        let computed_sure = calc_teslim_suresi(d_ise, d_teslim);
        let mut teslim_suresi = teslim_suresi;
        if !computed_sure.trim().is_empty() {
            teslim_suresi = computed_sure;
        }
        let audit = format!(
            "Düzenleme: {} ({})",
            ui.get_current_user(),
            chrono::Local::now().format("%d.%m.%Y %H:%M")
        );
        let db_path = resolve_db_path();
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute(
                "UPDATE data SET \"IKN\"=?1, \"Yuklenici Firma\"=?2, \"Ihale Adi\"=?3, \"Parti No\"=?4, \"Parti Son Teslim Tarihi\"=?5, \"Parti Tutari\"=?6, \"Parti Miktari\"=?7, \"Teslim Ambari\"=?8, \"Malzeme Detayi\"=?9, \"Sozlesme Tarihi\"=?10, \"Ihale Tarihi\"=?11, \"Ise Baslama Tarihi\"=?12, \"Parti Teslim Suresi\"=?13, \"Ihale Turu\"=?14, \"Ihale Usulu\"=?15, \"Yak. Maliyet\"=?16, \"Aciklama\"=?17, \"Ambar teslimi gerceklesti\"=?18, \"Heyet Baskanina Haber Verildi\"=?19, \"Testler basladi\"=?20, \"Test sonuclari geldi\"=?21, \"Muayene - Kabul  Evragi imzada\"=?22, \"Kabul Yapildi\"=?23, \"Fatura Kesildi\"=?24, \"Odeme Emri Hazirlandi\"=?25, \"Cari No\"=?26, \"Proje No\"=?27, \"Kart No\"=?28, \"Testler Basladi Detay\"=?29, \"Test Sonuclari Geldi Detay\"=?30, \"SonGuncelleme\"=?31 WHERE rowid=?32",
                rusqlite::params![ikn,firma,ihale,parti,teslim,tutar,miktar,teslim_ambari,malzeme,sozlesme,ihale_tarihi,ise_baslama,teslim_suresi,ihale_turu,ihale_usulu,yak,aciklama,
                    if ambar{1.0}else{0.0}, if heyet{1.0}else{0.0}, if test_b{1.0}else{0.0}, if test_s{1.0}else{0.0}, if kabul_r{1.0}else{0.0}, if kabul{1.0}else{0.0}, if fatura{1.0}else{0.0}, if odeme{1.0}else{0.0}, cari_no, proje_no, kart_no, test_lab, test_sonuc_lab, audit, rowid],
            ).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Kayıt Düzenleme",
                    &format!("IKN: {} | Firma: {} | RowID: {}", ikn, firma, rowid),
                );
                ui.set_editing(false);
                ui.set_status("Kayıt güncellendi".into());
                ui.invoke_load_data();
            }
            Err(e) => {
                ui.set_status(format!("HATA: {}", e).into());
            }
        }
    });

    // cancel-edit
    let ui_weak_cancel = ui.as_weak();
    ui.on_cancel_edit(move || {
        let Some(ui) = ui_weak_cancel.upgrade() else { return; };
        ui.set_editing(false);
        ui.set_edit_lock_header(false);
    });

    // suggest-firm: Yeni kayıt ekranında yazarken DB'deki eşleşmeleri açılır liste olarak öner.
    let ui_weak_sf = ui.as_weak();
    ui.on_suggest_firm(move |text| {
        let Some(ui) = ui_weak_sf.upgrade() else { return; };
        let out = suggest_values("Yuklenici Firma", &text, 6);
        let open = !out.is_empty();
        ui.set_new_firma_suggestions(slint::ModelRc::new(slint::VecModel::from(out)));
        ui.set_new_firma_suggest_open(open);
    });

    // sync-new-ise: Sözleşme Tarihi değişince İşe Başlama = Sözleşme + 1 gün
    // (Python NewTenderDialog.on_sozlesme_date_changed paritesi).
    let ui_weak_sync_ise = ui.as_weak();
    ui.on_sync_new_ise(move |val| {
        let Some(ui) = ui_weak_sync_ise.upgrade() else { return; };
        let v = val.to_string();
        if v.trim().is_empty() { return; }
        if chrono::NaiveDate::parse_from_str(v.trim(), "%Y-%m-%d").is_ok() {
            ui.set_new_ise_baslama(date_add_days(&v, 1).into());
        }
    });

    // open-new
    let ui_weak_open_new = ui.as_weak();
    ui.on_open_new(move || {
        let Some(ui) = ui_weak_open_new.upgrade() else { return; };
        ui.set_edit_lock_header(false);
        ui.set_new_firma_suggestions(slint::ModelRc::new(slint::VecModel::from(Vec::<slint::SharedString>::new())));
        ui.set_new_firma_suggest_open(false);
        ui.set_new_ihale_turu_options(slint::ModelRc::new(slint::VecModel::from(
            ihale_list_options("ihale_turu_list", "Ihale Turu"),
        )));
        ui.set_new_ihale_usulu_options(slint::ModelRc::new(slint::VecModel::from(
            ihale_list_options("ihale_usulu_list", "Ihale Usulu"),
        )));
        ui.set_new_ikn("".into());
        ui.set_new_firma("".into());
        ui.set_new_ihale("".into());
        ui.set_new_parti("".into());
        ui.set_new_teslim("".into());
        ui.set_new_tutar("".into());
        ui.set_new_ambar(false);
        ui.set_new_aciklama("".into());
        ui.set_new_miktar("".into());
        ui.set_new_teslim_ambari("".into());
        ui.set_new_malzeme("".into());
        // Python NewTenderDialog varsayılanları: sözleşme = bugün,
        // işe başlama = sözleşme + 1 gün, ihale tarihi = bugün.
        let today = chrono::Local::now().date_naive().format("%Y-%m-%d").to_string();
        let tomorrow = (chrono::Local::now().date_naive() + chrono::Duration::days(1))
            .format("%Y-%m-%d")
            .to_string();
        ui.set_new_sozlesme_tarihi(today.clone().into());
        ui.set_new_ihale_tarihi(today.into());
        ui.set_new_ise_baslama(tomorrow.into());
        ui.set_new_teslim_suresi("".into());
        ui.set_new_ihale_turu("".into());
        ui.set_new_ihale_usulu("".into());
        ui.set_new_yak_maliyet("".into());
        ui.set_new_tab(0);
        ui.set_new_sozlesme_tutari("".into());
        ui.set_new_parti_sayisi("1".into());
        ui.set_new_termin("30".into());
        ui.set_new_cari_no("".into());
        ui.set_new_proje_no("".into());
        ui.set_new_kart_no("".into());
        ui.set_new_dup_confirmed(false);
        ui.set_confirm_dup_open(false);
        ui.set_new_editing(true);
    });

    // save-new (Python NewTenderDialog.process_and_save paritesi)
    let ui_weak_save_new = ui.as_weak();
    ui.on_save_new(move || {
        let Some(ui) = ui_weak_save_new.upgrade() else { return; };
        let ikn = ui.get_new_ikn().to_string().trim().to_string();
        let firma = ui.get_new_firma().to_string().trim().to_string();
        let ihale = ui.get_new_ihale().to_string().trim().to_string();
        let soz_str = ui.get_new_sozlesme_tutari().to_string();
        let miktar_str = ui.get_new_miktar().to_string();
        let yak_str = ui.get_new_yak_maliyet().to_string();
        let sozlesme = ui.get_new_sozlesme_tarihi().to_string();
        let ihale_tarihi = ui.get_new_ihale_tarihi().to_string();
        let ise_baslama = ui.get_new_ise_baslama().to_string();
        let ihale_turu = ui.get_new_ihale_turu().to_string();
        let ihale_usulu = ui.get_new_ihale_usulu().to_string();
        let cari = ui.get_new_cari_no().to_string();
        let proje = ui.get_new_proje_no().to_string();
        let kart = ui.get_new_kart_no().to_string();
        let malzeme = ui.get_new_malzeme().to_string();

        // Python paritesi: zorunlu alanlar
        let mut eksik: Vec<&str> = Vec::new();
        if ikn.is_empty() { eksik.push("IKN"); }
        if ihale.is_empty() { eksik.push("İhale Adı"); }
        if firma.is_empty() { eksik.push("Yüklenici Firma"); }
        if !eksik.is_empty() {
            ui.set_status(format!("Zorunlu alanlar boş: {}", eksik.join(", ")).into());
            return;
        }

        // Toplam Parti Sayısı en az 1 olmalı (Python: ValueError -> uyarı)
        let parti_sayisi: i64 = ui
            .get_new_parti_sayisi()
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        if parti_sayisi < 1 {
            ui.set_status("Toplam Parti Sayısı en az 1 olmalıdır.".into());
            return;
        }
        // Termin aralığı: boş/geçersizse varsayılan 30 gün
        let termin: i64 = match ui.get_new_termin().trim().parse::<i64>() {
            Ok(v) if v > 0 => v,
            _ => 30,
        };

        let bugun = chrono::Local::now().date_naive();
        let d_sozlesme = match parse_date_opt("Sözleşme Tarihi", &sozlesme) {
            Ok(Some(v)) => v,
            Ok(None) => bugun,
            Err(e) => { ui.set_status(e.into()); return; }
        };
        let d_ihale = match parse_date_opt("İhale Tarihi", &ihale_tarihi) {
            Ok(Some(v)) => v,
            Ok(None) => bugun,
            Err(e) => { ui.set_status(e.into()); return; }
        };
        let d_ise = match parse_date_opt("İşe Başlama Tarihi", &ise_baslama) {
            Ok(Some(v)) => v,
            Ok(None) => d_sozlesme + chrono::Duration::days(1),
            Err(e) => { ui.set_status(e.into()); return; }
        };

        let toplam_tutar = parse_money_to_f64(&soz_str);
        let parti_tutari = toplam_tutar / parti_sayisi as f64;
        let parti_miktari = parse_money_to_f64(&miktar_str);
        let yak = parse_money_to_f64(&yak_str);

        // İlk parti teslim tarihi = Sözleşme Tarihi + Termin Aralığı
        let ilk_teslim = d_sozlesme + chrono::Duration::days(termin);

        // Python paritesi: aynı IKN + Firma varsa onay iste
        if !ui.get_new_dup_confirmed() {
            let existing = count_tender_rows(&ikn, &firma);
            if existing > 0 {
                ui.set_confirm_dup_message(format!(
                    "Bu IKN ({}) ve Firma ({}) birleşimiyle zaten {} kayıt bulunuyor.",
                    ikn, firma, existing
                ).into());
                ui.set_confirm_dup_open(true);
                return;
            }
        }

        let audit = format!(
            "Kayıt: {} ({})",
            ui.get_current_user(),
            chrono::Local::now().format("%d.%m.%Y %H:%M")
        );
        let soz_db = d_sozlesme.format("%Y-%m-%d").to_string();
        let ise_db = d_ise.format("%Y-%m-%d").to_string();
        let ihale_db = d_ihale.format("%Y-%m-%d").to_string();
        let db_path = resolve_db_path();
        let result = (|| -> Result<(), String> {
            let mut conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            for i in 1..=parti_sayisi {
                let teslim = ilk_teslim + chrono::Duration::days(termin * (i - 1));
                let sure_days = (teslim - d_ise).num_days() + 1;
                let teslim_suresi: Option<String> = if sure_days > 0 {
                    Some(format!("{} Gün", sure_days))
                } else {
                    None
                };
                tx.execute(
                    "INSERT INTO data (\"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \"Parti No\", \"Parti Son Teslim Tarihi\", \"Parti Miktari\", \"Parti Tutari\", \"Ambar teslimi gerceklesti\", \"Testler basladi\", \"Test sonuclari geldi\", \"Muayene - Kabul  Evragi imzada\", \"Kabul Yapildi\", \"Fatura Kesildi\", \"Odeme Emri Hazirlandi\", \"Aciklama\", \"SonGuncelleme\", \"Sozlesme Tarihi\", \"Ise Baslama Tarihi\", \"Parti Teslim Suresi\", \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \"Ihale Tarihi\", \"Cari No\", \"Proje No\", \"Kart No\", \"Malzeme Detayi\") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
                    rusqlite::params![
                        ikn, firma, ihale, i,
                        teslim.format("%Y-%m-%d").to_string(),
                        parti_miktari, parti_tutari,
                        0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64,
                        "", audit,
                        soz_db, ise_db, teslim_suresi,
                        ihale_turu, ihale_usulu, yak, ihale_db,
                        cari, proje, kart, malzeme
                    ],
                ).map_err(|e| e.to_string())?;
            }
            tx.commit().map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Kayıt Oluşturma",
                    &format!("IKN: {}, Firma: {}, Parti Sayısı: {}", ikn, firma, parti_sayisi),
                );
                ui.set_new_editing(false);
                ui.set_new_firma_suggest_open(false);
                ui.set_new_dup_confirmed(false);
                ui.set_confirm_dup_open(false);
                ui.set_status("Yeni kayıt eklendi".into());
                ui.invoke_load_data();
            }
            Err(e) => {
                ui.set_status(format!("HATA: {}", e).into());
            }
        }
    });

    // cancel-new
    let ui_weak_cancel_new = ui.as_weak();
    ui.on_cancel_new(move || {
        let Some(ui) = ui_weak_cancel_new.upgrade() else { return; };
        ui.set_new_editing(false);
        ui.set_new_firma_suggest_open(false);
        ui.set_new_dup_confirmed(false);
        ui.set_confirm_dup_open(false);
    });

    // confirm-dup-continue / confirm-dup-cancel
    let ui_weak_dup_cont = ui.as_weak();
    ui.on_confirm_dup_continue(move || {
        let Some(ui) = ui_weak_dup_cont.upgrade() else { return; };
        ui.set_new_dup_confirmed(true);
        ui.set_confirm_dup_open(false);
        ui.invoke_save_new();
    });

    let ui_weak_dup_cancel = ui.as_weak();
    ui.on_confirm_dup_cancel(move || {
        let Some(ui) = ui_weak_dup_cancel.upgrade() else { return; };
        ui.set_new_dup_confirmed(false);
        ui.set_confirm_dup_open(false);
        ui.set_status("Kayıt iptal edildi (mevcut IKN+Firma)".into());
    });

    fn last_delivery_date_for(ikn: &str, firma: &str) -> String {
        let db_path = resolve_db_path();
        let Ok(conn) = rusqlite::Connection::open(&db_path) else { return String::new(); };
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        let mut stmt = match conn.prepare(r#"SELECT "Parti Son Teslim Tarihi" FROM data WHERE "IKN"=?1 AND "Yuklenici Firma"=?2 AND TRIM(COALESCE("Parti Son Teslim Tarihi",''))<>''"#) {
            Ok(s) => s,
            Err(_) => return String::new(),
        };
        let mut best: Option<chrono::NaiveDate> = None;
        let rows = stmt.query_map(rusqlite::params![ikn, firma], |r| {
            Ok(value_to_string(r.get::<_, rusqlite::types::Value>(0)?))
        });
        if let Ok(rows) = rows {
            for v in rows.flatten() {
                let t = v.trim().to_string();
                let head = t.get(..10).unwrap_or(t.as_str()).to_string();
                if let Ok(d) = chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d") {
                    if best.map(|b| d > b).unwrap_or(true) { best = Some(d); }
                } else if let Ok(d) = chrono::NaiveDate::parse_from_str(&head, "%d.%m.%Y") {
                    if best.map(|b| d > b).unwrap_or(true) { best = Some(d); }
                }
            }
        }
        best.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
    }

    fn recalc_batch_dates_ui(ui: &MainWindow) {
        let son = ui.get_batch_son_teslim().to_string();
        let termin: i64 = ui.get_batch_termin().to_string().trim().parse().unwrap_or(0);
        let sayisi: i64 = ui.get_batch_sayisi().to_string().trim().parse().unwrap_or(1).max(1);
        let baslangic: i64 = ui.get_batch_baslangic().to_string().trim().parse().unwrap_or(1);
        let son_date = parse_date_opt("", &son).ok().flatten();
        let Some(base) = son_date else {
            ui.set_batch_ilk_teslim("".into());
            ui.set_batch_tarih_ozeti("Son teslim tarihi bulunamadı; önce mevcut parti teslim tarihi olmalı.".into());
            return;
        };
        if termin <= 0 {
            ui.set_batch_ilk_teslim("".into());
            ui.set_batch_tarih_ozeti("Termin aralığı girildiğinde tarihler hesaplanır.".into());
            return;
        }
        let first = base + chrono::Duration::days(termin);
        ui.set_batch_ilk_teslim(first.format("%d.%m.%Y").to_string().into());
        let mut parts: Vec<String> = Vec::new();
        for i in 0..sayisi.min(8) {
            let d = base + chrono::Duration::days(termin * (i + 1));
            let parti_no = baslangic + i;
            parts.push(format!("P{}: {}", parti_no, d.format("%d.%m.%Y")));
        }
        if sayisi > 8 { parts.push(format!("... (+{} parti)", sayisi - 8)); }
        ui.set_batch_tarih_ozeti(format!("Hesaplanan tarihler: {}", parts.join("  |  ")).into());
    }

    // open-batch
    let ui_weak_open_batch = ui.as_weak();
    ui.on_open_batch(move || {
        let Some(ui) = ui_weak_open_batch.upgrade() else { return; };
        // Python: tabloda seçili ihale satırının bilgileriyle açılır.
        let (ikn, firma, ihale) = if ui.get_active_tab() == 3 && !ui.get_selected_ikn().is_empty() {
            (
                ui.get_selected_ikn().to_string(),
                ui.get_selected_firma().to_string(),
                ui.get_selected_ihale().to_string(),
            )
        } else {
            (String::new(), String::new(), String::new())
        };
        let bas = if ikn.trim().is_empty() { String::new() } else { next_parti_no(&ikn, &firma).to_string() };
        let son_teslim = if ikn.trim().is_empty() { String::new() } else { last_delivery_date_for(&ikn, &firma) };
        ui.set_batch_ikn(ikn.into());
        ui.set_batch_firma(firma.into());
        ui.set_batch_ihale(ihale.into());
        ui.set_batch_sayisi("1".into());
        ui.set_batch_termin("".into());
        ui.set_batch_ilk_teslim("".into());
        ui.set_batch_miktar("".into());
        ui.set_batch_tutar("".into());
        ui.set_batch_aciklama("".into());
        ui.set_batch_baslangic(bas.into());
        ui.set_batch_son_teslim(son_teslim.into());
        ui.set_batch_tarih_ozeti("".into());
        ui.set_batch_editing(true);
        recalc_batch_dates_ui(&ui);
    });

    // open-batch-for (kart/satır "Yeni Parti")
    let ui_weak_open_batch_for = ui.as_weak();
    ui.on_open_batch_for(move |rowid| {
        let Some(ui) = ui_weak_open_batch_for.upgrade() else { return; };
        let (ikn, firma, ihale) = batch_context_for(rowid as i64)
            .unwrap_or_else(|| (String::new(), String::new(), String::new()));
        let bas = if ikn.trim().is_empty() { String::new() } else { next_parti_no(&ikn, &firma).to_string() };
        let son_teslim = if ikn.trim().is_empty() { String::new() } else { last_delivery_date_for(&ikn, &firma) };
        ui.set_batch_ikn(ikn.into());
        ui.set_batch_firma(firma.into());
        ui.set_batch_ihale(ihale.into());
        ui.set_batch_sayisi("1".into());
        ui.set_batch_termin("".into());
        ui.set_batch_ilk_teslim("".into());
        ui.set_batch_miktar("".into());
        ui.set_batch_tutar("".into());
        ui.set_batch_aciklama("".into());
        ui.set_batch_baslangic(bas.into());
        ui.set_batch_son_teslim(son_teslim.into());
        ui.set_batch_tarih_ozeti("".into());
        ui.set_batch_editing(true);
        recalc_batch_dates_ui(&ui);
    });

    // recalc-batch-dates
    let ui_weak_recalc_batch = ui.as_weak();
    ui.on_recalc_batch_dates(move || {
        let Some(ui) = ui_weak_recalc_batch.upgrade() else { return; };
        recalc_batch_dates_ui(&ui);
    });

    // save-batch
    let ui_weak_save_batch = ui.as_weak();
    ui.on_save_batch(move || {
        let Some(ui) = ui_weak_save_batch.upgrade() else { return; };
        let ikn = ui.get_batch_ikn().to_string();
        let firma = ui.get_batch_firma().to_string();
        let ihale = ui.get_batch_ihale().to_string();
        let sayisi: i32 = ui.get_batch_sayisi().to_string().trim().parse().unwrap_or(1);
        let termin: i64 = ui.get_batch_termin().to_string().trim().parse().unwrap_or(30);
        let ilk_teslim = ui.get_batch_ilk_teslim().to_string();
        let miktar = ui.get_batch_miktar().to_string();
        let tutar_str = ui.get_batch_tutar().to_string();
        let aciklama = ui.get_batch_aciklama().to_string();
        if ikn.trim().is_empty() || firma.trim().is_empty() {
            ui.set_status("IKN ve Yüklenici Firma zorunludur".into());
            return;
        }
        if sayisi < 1 {
            ui.set_status("Eklenecek parti sayısı en az 1 olmalıdır".into());
            return;
        }
        if termin < 0 {
            ui.set_status("Termin aralığı negatif olamaz".into());
            return;
        }
        let tutar: Option<f64> = {
            let s = tutar_str.replace('.', "").replace(',', ".");
            s.parse().ok()
        };

        let result = insert_batch_rows(
            &ikn,
            &firma,
            &ihale,
            sayisi,
            termin,
            &ilk_teslim,
            &miktar,
            tutar,
            &aciklama,
            &ui.get_current_user(),
        );

        match result {
            Ok(n) => {
                log_action(
                    &ui.get_current_user(),
                    "Parti Ekleme",
                    &format!(
                        "IKN: {}, Firma: {}, {} yeni parti eklendi, Termin: {} gün, İlk Teslim: {}",
                        ikn,
                        firma,
                        n,
                        termin,
                        if ilk_teslim.trim().is_empty() { "(otomatik)" } else { ilk_teslim.trim() }
                    ),
                );
                ui.set_batch_editing(false);
                ui.set_status(format!("{} parti eklendi", n).into());
                ui.invoke_load_data();
            }
            Err(e) => {
                ui.set_status(format!("HATA: {}", e).into());
            }
        }
    });

    // cancel-batch
    let ui_weak_cancel_batch = ui.as_weak();
    ui.on_cancel_batch(move || {
        let Some(ui) = ui_weak_cancel_batch.upgrade() else { return; };
        ui.set_batch_editing(false);
    });

    // export-firms-excel callback
    let ui_weak_export_firms = ui.as_weak();
    ui.on_export_firms_excel(move || {
        let Some(ui) = ui_weak_export_firms.upgrade() else { return; };
        let rows = ui.get_firm_rows();
        if rows.row_count() == 0 {
            ui.set_status("Dışa aktarılacak firma özeti yok".into());
            return;
        }
        let path = choose_export_path("firma_ozetleri.xlsx");
        let result = (|| -> Result<String, String> {
            use rust_xlsxwriter::{Format, Workbook};
            let mut workbook = Workbook::new();
            let header_fmt = Format::new()
                .set_bold()
                .set_font_color("FFFFFF")
                .set_background_color("1E3A8A");
            let money_fmt = Format::new().set_num_format("#,##0.00");
            let ws = workbook.add_worksheet();
            ws.set_name("Firma Özetleri").map_err(|e| e.to_string())?;
            let headers = ["Firma", "İhale", "Parti", "Toplam Tutar (TL)"];
            let hr: u32 = 0;
            for (i, h) in headers.iter().enumerate() {
                ws.write_string(hr, i as u16, *h).map_err(|e| e.to_string())?;
                ws.set_cell_format(hr, i as u16, &header_fmt).map_err(|e| e.to_string())?;
            }
            let _ = ws.set_row_height(hr, 28.0);
            ws.set_freeze_panes(hr + 1, 0).map_err(|e| e.to_string())?;
            let n = rows.row_count();
            ws.autofilter(hr, 0, hr + n as u32, headers.len() as u16 - 1).map_err(|e| e.to_string())?;
            for i in 0..n {
                let row = rows.row_data(i as usize).ok_or("firm row missing")?;
                let r = hr + 1 + i as u32;
                ws.write_string(r, 0, &row.name).map_err(|e| e.to_string())?;
                let ih = row.tender_count.trim();
                if !ih.is_empty() && ih.chars().all(|c| c.is_ascii_digit()) {
                    ws.write_number(r, 1, ih.parse::<f64>().unwrap_or(0.0)).map_err(|e| e.to_string())?;
                } else {
                    ws.write_string(r, 1, &row.tender_count).map_err(|e| e.to_string())?;
                }
                let pt = row.part_count.trim();
                if !pt.is_empty() && pt.chars().all(|c| c.is_ascii_digit()) {
                    ws.write_number(r, 2, pt.parse::<f64>().unwrap_or(0.0)).map_err(|e| e.to_string())?;
                } else {
                    ws.write_string(r, 2, &row.part_count).map_err(|e| e.to_string())?;
                }
                let vol = parse_money_to_f64(row.volume.as_str());
                if vol != 0.0 { ws.write_number_with_format(r, 3, vol, &money_fmt).map_err(|e| e.to_string())?; } else { ws.write_string(r, 3, &row.volume).map_err(|e| e.to_string())?; }
            }
            ws.set_column_width(0, 38.0).ok();
            ws.set_column_width(1, 10.0).ok();
            ws.set_column_width(2, 10.0).ok();
            ws.set_column_width(3, 20.0).ok();
            workbook.save(&path).map_err(|e| e.to_string())?;
            Ok(path.display().to_string())
        })();
        match result {
            Ok(p) => ui.set_status(format!("Excel kaydedildi: {}", p).into()),
            Err(e) => ui.set_status(format!("Excel hata: {}", e).into()),
        }
    });

    // export-excel callback
    let ui_weak_export = ui.as_weak();
    ui.on_export_excel(move || {
        let Some(ui) = ui_weak_export.upgrade() else { return; };

        // Sözleşme Bilgileri sekmesi: Python TenderWidget gibi iki sayfa
        // (ihale listesi + seçili ihalenin parti detayları) dışa aktarılır.
        if ui.get_active_tab() == 3 && ui.get_tender_rows().row_count() > 0 {
            let tenders = ui.get_tender_rows();
            let parts = ui.get_part_rows();
            let path = choose_export_path("ihale_detaylari.xlsx");
            let result = (|| -> Result<String, String> {
                use rust_xlsxwriter::{Format, Workbook};
                let mut workbook = Workbook::new();
                let title_fmt = Format::new().set_bold().set_font_size(14.0);
                let header_fmt = Format::new()
                    .set_bold()
                    .set_font_color("FFFFFF")
                    .set_background_color("1E3A8A");

                // Python TenderWidget.export_to_excel: tablo başlıkları aynen kullanılır.
                let headers = ["IKN", "Firma", "İhale Adı", "İhale Tarihi", "Sözleşme Tarihi", "İşe Başlama", "Parti Teslim Süresi", "İş Sonu", "Yak. Maliyet", "Sözleşme Tutarı", "Toplam Parti", "Kalan Parti"];
                {
                    let ws = workbook.add_worksheet();
                    ws.set_name("İhale Listesi").map_err(|e| e.to_string())?;
                    let money_fmt = Format::new().set_num_format("#,##0.00");
                    // Python _xlsx_add_table_sheet (title yok): header_row=1 (0-based 0), freeze below header.
                    let hr: u32 = 0;
                    for (i, h) in headers.iter().enumerate() {
                        ws.write_string(hr, i as u16, *h).map_err(|e| e.to_string())?;
                        ws.set_cell_format(hr, i as u16, &header_fmt).map_err(|e| e.to_string())?;
                    }
                    let _ = ws.set_row_height(hr, 28.0);
                    ws.set_freeze_panes(hr + 1, 0).map_err(|e| e.to_string())?;
                    let n = tenders.row_count();
                    ws.autofilter(hr, 0, hr + n as u32, headers.len() as u16 - 1).map_err(|e| e.to_string())?;
                    for i in 0..n {
                        let row = tenders.row_data(i as usize).ok_or("tender row missing")?;
                        let r = hr + 1 + i as u32;
                        ws.write_string(r, 0, &row.ikn).map_err(|e| e.to_string())?;
                        ws.write_string(r, 1, &row.firma).map_err(|e| e.to_string())?;
                        ws.write_string(r, 2, &row.ihale).map_err(|e| e.to_string())?;
                        ws.write_string(r, 3, &row.ihale_tarihi).map_err(|e| e.to_string())?;
                        ws.write_string(r, 4, &row.sozlesme_tarihi).map_err(|e| e.to_string())?;
                        ws.write_string(r, 5, &row.ise_baslama).map_err(|e| e.to_string())?;
                        ws.write_string(r, 6, &row.teslim_suresi).map_err(|e| e.to_string())?;
                        ws.write_string(r, 7, &row.is_sonu).map_err(|e| e.to_string())?;
                        let yak = parse_money_to_f64(row.yaklasik_maliyet.as_str());
                        if yak != 0.0 { ws.write_number_with_format(r, 8, yak, &money_fmt).map_err(|e| e.to_string())?; } else { ws.write_string(r, 8, &row.yaklasik_maliyet).map_err(|e| e.to_string())?; }
                        let soz = parse_money_to_f64(row.sozlesme_tutari.as_str());
                        if soz != 0.0 { ws.write_number_with_format(r, 9, soz, &money_fmt).map_err(|e| e.to_string())?; } else { ws.write_string(r, 9, &row.sozlesme_tutari).map_err(|e| e.to_string())?; }
                        let tp = row.toplam_parti.trim();
                        if !tp.is_empty() && tp.chars().all(|c| c.is_ascii_digit()) {
                            ws.write_number(r, 10, tp.parse::<f64>().unwrap_or(0.0)).map_err(|e| e.to_string())?;
                        } else {
                            ws.write_string(r, 10, &row.toplam_parti).map_err(|e| e.to_string())?;
                        }
                        let kp = row.kalan_parti.trim();
                        if !kp.is_empty() && kp.chars().all(|c| c.is_ascii_digit()) {
                            ws.write_number(r, 11, kp.parse::<f64>().unwrap_or(0.0)).map_err(|e| e.to_string())?;
                        } else {
                            ws.write_string(r, 11, &row.kalan_parti).map_err(|e| e.to_string())?;
                        }
                    }
                    let widths = [14.0, 26.0, 38.0, 13.0, 13.0, 13.0, 16.0, 13.0, 16.0, 16.0, 12.0, 12.0];
                    for (i, w) in widths.iter().enumerate() { ws.set_column_width(i as u16, *w).map_err(|e| e.to_string())?; }
                }

                {
                    let ws = workbook.add_worksheet();
                    ws.set_name("Seçili İhale Detayları").map_err(|e| e.to_string())?;
                    let title = format!("İhale: {} (IKN: {})", ui.get_selected_ihale(), ui.get_selected_ikn());
                    let headers2 = ["Parti No", "Teslim Tarihi", "Miktar", "Tutar", "Durum", "Açıklama"];
                    ws.merge_range(0, 0, 0, headers2.len() as u16 - 1, title.as_str(), &title_fmt).map_err(|e| e.to_string())?;
                    let hr: u32 = 2;
                    for (i, h) in headers2.iter().enumerate() {
                        ws.write_string(hr, i as u16, *h).map_err(|e| e.to_string())?;
                        ws.set_cell_format(hr, i as u16, &header_fmt).map_err(|e| e.to_string())?;
                    }
                    ws.set_freeze_panes(hr + 1, 0).map_err(|e| e.to_string())?;
                    let n = parts.row_count();
                    ws.autofilter(hr, 0, hr + n as u32, headers2.len() as u16 - 1).map_err(|e| e.to_string())?;
                    let money_fmt2 = Format::new().set_num_format("#,##0.00");
                    for i in 0..n {
                        let row = parts.row_data(i as usize).ok_or("part row missing")?;
                        let r = hr + 1 + i as u32;
                        ws.write_string(r, 0, &row.parti_no).map_err(|e| e.to_string())?;
                        ws.write_string(r, 1, &row.teslim).map_err(|e| e.to_string())?;
                        let m = parse_money_to_f64(row.miktar.as_str());
                        if m != 0.0 { ws.write_number_with_format(r, 2, m, &money_fmt2).map_err(|e| e.to_string())?; } else { ws.write_string(r, 2, &row.miktar).map_err(|e| e.to_string())?; }
                        let t = parse_money_to_f64(row.tutar.as_str());
                        if t != 0.0 { ws.write_number_with_format(r, 3, t, &money_fmt2).map_err(|e| e.to_string())?; } else { ws.write_string(r, 3, &row.tutar).map_err(|e| e.to_string())?; }
                        ws.write_string(r, 4, &row.durum).map_err(|e| e.to_string())?;
                        ws.write_string(r, 5, &row.aciklama).map_err(|e| e.to_string())?;
                    }
                    let widths = [10.0, 14.0, 14.0, 16.0, 14.0, 40.0];
                    for (i, w) in widths.iter().enumerate() { ws.set_column_width(i as u16, *w).map_err(|e| e.to_string())?; }
                }

                workbook.save(&path).map_err(|e| e.to_string())?;
                Ok(path.to_string_lossy().to_string())
            })();
            match result {
                Ok(p) => {
                    log_action(
                        &ui.get_current_user(),
                        "Excel Dışa Aktar (İhale Detayları)",
                        &format!("Dosya: {}", p),
                    );
                    ui.set_status(format!("Excel kaydedildi: {}", p).into());
                }
                Err(e) => ui.set_status(format!("Excel HATA: {}", e).into()),
            }
            return;
        }

        let model = ui.get_rows();
        let n = model.row_count();

        // Python TenderWidget.export_to_excel paritesi: "İşlem" sütunu hariç
        // 29 sütunlu tablo, "İhale ve Parti Bilgileri" sayfası, başlık satırı yok.
        let path = choose_export_path("tum_ihale_parti_bilgileri.xlsx");

        let result = (|| -> Result<String, String> {
            use rust_xlsxwriter::{Format, Workbook};
            let mut workbook = Workbook::new();
            let worksheet = workbook.add_worksheet();
            worksheet.set_name("İhale ve Parti Bilgileri").map_err(|e| e.to_string())?;

            let headers = [
                "IKN", "Firma", "İhale Adı", "İhale Tarihi", "Sözl. Tarihi", "İşe Başlama",
                "Parti Teslim Süresi", "Parti Tarihi", "Parti No", "Miktar", "Malzeme Detayı",
                "Tutar", "Ambar", "Bşk. Haber", "Test B.", "Test S.", "Rapor", "Kabul",
                "Ödeme", "Açıklama", "İhale Türü", "İhale Usulü", "Yak. Maliyet",
                "Cari No", "Proje No", "Kart No", "Test Detay (B)", "Test Detay (S)", "Teslim Ambarı",
            ];
            let header_fmt = Format::new()
                .set_bold()
                .set_font_color("FFFFFF")
                .set_background_color("1E3A8A");
            let money_fmt = Format::new().set_num_format("#,##0.00");
            let header_row: u32 = 0;
            for (i, h) in headers.iter().enumerate() {
                worksheet.write_string(header_row, i as u16, *h).map_err(|e| e.to_string())?;
                worksheet.set_cell_format(header_row, i as u16, &header_fmt).map_err(|e| e.to_string())?;
            }
            worksheet.set_freeze_panes(header_row + 1, 0).map_err(|e| e.to_string())?;
            let _ = worksheet.set_row_height(header_row, 28.0);
            let last_row = header_row + n as u32;
            worksheet.autofilter(header_row, 0, last_row, headers.len() as u16 - 1).map_err(|e| e.to_string())?;

            // Tabloda görünmeyen alanları (ihale/işe başlama/malzeme/tür/usul/yak/cari/proje/kart) DB'den tamamla.
            let db_path = resolve_db_path();
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let mut extra_stmt = conn
                .prepare("SELECT \"Ihale Tarihi\", \"Ise Baslama Tarihi\", \"Malzeme Detayi\", \
                          \"Ihale Turu\", \"Ihale Usulu\", \"Yak. Maliyet\", \
                          \"Cari No\", \"Proje No\", \"Kart No\" FROM data WHERE rowid=?1")
                .map_err(|e| e.to_string())?;

            for i in 0..n {
                let row = model.row_data(i as usize).ok_or("row missing")?;
                let r = header_row + 1 + i as u32;
                let extras: [String; 9] = extra_stmt
                    .query_row([row.rowid as i64], |x| {
                        let mut out: [String; 9] = std::array::from_fn(|_| String::new());
                        for (i, slot) in out.iter_mut().enumerate() {
                            *slot = value_to_string(x.get::<_, rusqlite::types::Value>(i)?);
                        }
                        Ok(out)
                    })
                    .unwrap_or_else(|_| std::array::from_fn(|_| String::new()));

                let bol = |b: bool| if b { "✓" } else { "○" };
                worksheet.write_string(r, 0, &row.ikn).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 1, &row.firma).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 2, &row.ihale).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 3, &fmt_date(&extras[0])).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 4, &row.sozlesme_tarihi).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 5, &fmt_date(&extras[1])).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 6, if row.teslim_suresi.is_empty() { "-" } else { row.teslim_suresi.as_str() }).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 7, &row.teslim).map_err(|e| e.to_string())?;
                // Python Parti No: rakamsa Excel'e sayı olarak yazılır (UserRole int).
                let parti_txt = row.parti_no.trim();
                if !parti_txt.is_empty() && parti_txt.chars().all(|c| c.is_ascii_digit()) {
                    let v: f64 = parti_txt.parse().unwrap_or(0.0);
                    let int_fmt = Format::new().set_num_format("#,##0");
                    worksheet.write_number_with_format(r, 8, v, &int_fmt).map_err(|e| e.to_string())?;
                } else {
                    worksheet.write_string(r, 8, &row.parti_no).map_err(|e| e.to_string())?;
                }
                worksheet.write_number_with_format(r, 9, parse_money_to_f64(&row.miktar), &money_fmt).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 10, &extras[2]).map_err(|e| e.to_string())?;
                worksheet.write_number_with_format(r, 11, parse_money_to_f64(&row.tutar), &money_fmt).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 12, bol(row.s_ambar)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 13, bol(row.s_heyet)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 14, bol(row.s_test_basladi)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 15, bol(row.s_test_sonucu)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 16, bol(row.s_kabul_imza)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 17, bol(row.s_kabul)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 18, bol(row.s_odeme)).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 19, &row.aciklama).map_err(|e| e.to_string())?;
                let ihale_turu = if extras[3].is_empty() { "-" } else { extras[3].as_str() };
                let ihale_usulu = if extras[4].is_empty() { "-" } else { extras[4].as_str() };
                worksheet.write_string(r, 20, ihale_turu).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 21, ihale_usulu).map_err(|e| e.to_string())?;
                worksheet.write_number_with_format(r, 22, parse_money_to_f64(&extras[5]), &money_fmt).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 23, &format_int_no(&extras[6])).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 24, &format_int_no(&extras[7])).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 25, &format_int_no(&extras[8])).map_err(|e| e.to_string())?;
                let t_b = if row.test_lab.is_empty() { "-" } else { row.test_lab.as_str() };
                let t_s = if row.test_sonuc_lab.is_empty() { "-" } else { row.test_sonuc_lab.as_str() };
                worksheet.write_string(r, 26, t_b).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 27, t_s).map_err(|e| e.to_string())?;
                worksheet.write_string(r, 28, &row.ambar).map_err(|e| e.to_string())?;
            }

            let widths = [12.0, 24.0, 32.0, 13.0, 13.0, 13.0, 16.0, 13.0, 8.0, 12.0, 28.0,
                          14.0, 8.0, 12.0, 9.0, 9.0, 9.0, 9.0, 9.0, 30.0, 14.0, 14.0, 16.0,
                          12.0, 12.0, 12.0, 22.0, 22.0, 18.0];
            for (i, w) in widths.iter().enumerate() {
                worksheet.set_column_width(i as u16, *w).map_err(|e| e.to_string())?;
            }

            workbook.save(&path).map_err(|e| e.to_string())?;
            Ok(path.to_string_lossy().to_string())
        })();

        match result {
            Ok(p) => {
                log_action(
                    &ui.get_current_user(),
                    "Excel Dışa Aktar",
                    &format!("Dosya: {}", p),
                );
                ui.set_status(format!("Excel kaydedildi: {}", p).into());
            }
            Err(e) => ui.set_status(format!("Excel HATA: {}", e).into()),
        }
    });

    // hash_password helper (mirrors Python)
    fn hash_password(password: &str) -> String {
        use rand::RngCore;
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = hex::encode(salt_bytes);
        let mut out = vec![0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt.as_bytes(), 100_000, &mut out);
        format!("{}${}", salt, hex::encode(out))
    }

    // load-users
    let ui_weak_load_users = ui.as_weak();
    ui.on_load_users(move || {
        let Some(ui) = ui_weak_load_users.upgrade() else { return; };
        let db_path = resolve_db_path();
        let result = (|| -> Result<Vec<UserRow>, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let mut stmt = conn.prepare("SELECT username, role FROM users ORDER BY username").map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| {
                Ok(UserRow {
                    username: r.get::<_, Option<String>>(0)?.unwrap_or_default().into(),
                    role: r.get::<_, Option<String>>(1)?.unwrap_or_else(|| "user".into()).into(),
                })
            }).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })();
        match result {
            Ok(vec) => {
                let model = slint::ModelRc::new(slint::VecModel::from(vec));
                ui.set_users(model);
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // open-user-mgmt
    let ui_weak_open_um = ui.as_weak();
    ui.on_open_user_mgmt(move || {
        let Some(ui) = ui_weak_open_um.upgrade() else { return; };
        // Python: kullanıcı işlemleri herkese açık; yalnızca yönetim
        // bölümleri admin'e görünür (şifre değiştirme herkese açık).
        ui.set_self_pw("".into());
        ui.set_self_pw_confirm("".into());
        ui.set_admin_pw_target("".into());
        ui.set_admin_pw("".into());
        ui.set_admin_pw_confirm("".into());
        ui.set_status("".into());
        if ui.get_can_manage_users() {
            ui.invoke_load_users();
        } else {
            let empty = slint::ModelRc::new(slint::VecModel::from(Vec::<UserRow>::new()));
            ui.set_users(empty);
        }
        ui.set_user_mgmt_editing(true);
    });

    // close-user-mgmt
    let ui_weak_close_um = ui.as_weak();
    ui.on_close_user_mgmt(move || {
        let Some(ui) = ui_weak_close_um.upgrade() else { return; };
        ui.set_user_mgmt_editing(false);
    });

    // add-user
    let ui_weak_add_user = ui.as_weak();
    ui.on_add_user(move || {
        let Some(ui) = ui_weak_add_user.upgrade() else { return; };
        if !ui.get_can_manage_users() { ui.set_status("Admin yetkisi gerekli".into()); return; }
        let username = ui.get_new_user_name().to_string();
        let password = ui.get_new_user_password().to_string();
        let role_idx = ui.get_new_user_role();
        let role = match role_idx {
            1 => "editor",
            2 => "admin",
            _ => "user",
        };
        if username.trim().is_empty() || password.is_empty() {
            ui.set_status("Kullanıcı adı ve şifre gerekli".into());
            return;
        }
        let hashed = hash_password(&password);
        let db_path = resolve_db_path();
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?1, ?2, ?3)",
                rusqlite::params![username, hashed, role],
            ).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Kullanıcı Ekleme",
                    &format!("Yeni Kullanıcı: {}, Rol: {}", username, role),
                );
                ui.set_new_user_name("".into());
                ui.set_new_user_password("".into());
                ui.set_new_user_role(0);
                ui.set_status(format!("Kullanıcı eklendi: {} ({})", username, role).into());
                ui.invoke_load_users();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // change-role
    let ui_weak_change_role = ui.as_weak();
    ui.on_change_role(move |username| {
        let Some(ui) = ui_weak_change_role.upgrade() else { return; };
        if !ui.get_can_manage_users() { ui.set_status("Admin yetkisi gerekli".into()); return; }
        let username = username.to_string();
        let db_path = resolve_db_path();
        let result = (|| -> Result<String, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let current: String = conn.query_row("SELECT role FROM users WHERE username=?1", [&username], |r| r.get(0)).map_err(|e| e.to_string())?;
            // Python: ana 'admin' kullanıcısının yetkisi alınamaz.
            if username == "admin" && current == "admin" {
                return Err("Ana 'admin' kullanıcısının yetkisi alınamaz".to_string());
            }
            let new_role = match current.as_str() {
                "user" => "editor",
                "editor" => "admin",
                _ => "user",
            };
            conn.execute("UPDATE users SET role=?1 WHERE username=?2", rusqlite::params![new_role, username]).map_err(|e| e.to_string())?;
            Ok(new_role.to_string())
        })();
        match result {
            Ok(nr) => {
                log_action(
                    &ui.get_current_user(),
                    "Yetki Güncelleme",
                    &format!("Kullanıcı: {}, Yeni Rol: {}", username, nr),
                );
                ui.set_status(format!("Rol güncellendi: {} -> {}", username, nr).into());
                ui.invoke_load_users();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // reset-password
    let ui_weak_reset_pw = ui.as_weak();
    ui.on_reset_password(move |username| {
        let Some(ui) = ui_weak_reset_pw.upgrade() else { return; };
        if !ui.get_can_manage_users() { ui.set_status("Admin yetkisi gerekli".into()); return; }
        let username = username.to_string();
        // reset to "123456" default
        let hashed = hash_password("123456");
        let db_path = resolve_db_path();
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute("UPDATE users SET password=?1 WHERE username=?2", rusqlite::params![hashed, username]).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => ui.set_status(format!("Şifre sıfırlandı (123456): {}", username).into()),
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // delete-user
    let ui_weak_delete_user = ui.as_weak();
    ui.on_delete_user(move |username| {
        let Some(ui) = ui_weak_delete_user.upgrade() else { return; };
        if !ui.get_can_manage_users() { ui.set_status("Admin yetkisi gerekli".into()); return; }
        let username = username.to_string();
        if username == "admin" {
            ui.set_status("admin kullanıcısı silinemez".into());
            return;
        }
        let db_path = resolve_db_path();
        let result = (|| -> Result<(), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM users WHERE username=?1", rusqlite::params![username]).map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Kullanıcı Silme",
                    &format!("Kullanıcı: {}", username),
                );
                ui.set_status(format!("Kullanıcı silindi: {}", username).into());
                ui.invoke_load_users();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // change-own-password (Python UserManagementDialog "Şifre Değiştir")
    let ui_weak_change_own_pw = ui.as_weak();
    ui.on_change_own_password(move || {
        let Some(ui) = ui_weak_change_own_pw.upgrade() else { return; };
        let username = ui.get_current_user().to_string();
        let pw1 = ui.get_self_pw().to_string();
        let pw2 = ui.get_self_pw_confirm().to_string();
        if pw1.is_empty() {
            ui.set_status("Şifre boş olamaz!".into());
            return;
        }
        if pw1 != pw2 {
            ui.set_status("Şifreler uyuşmuyor!".into());
            return;
        }
        let hashed = hash_password(&pw1);
        let db_path = resolve_db_path();
        let result = (|| -> Result<usize, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute(
                "UPDATE users SET password=?1 WHERE username=?2",
                rusqlite::params![hashed, username],
            ).map_err(|e| e.to_string())
        })();
        match result {
            Ok(0) => ui.set_status("Şifre güncellenemedi (kullanıcı bulunamadı)".into()),
            Ok(_) => {
                log_action(&username, "Şifre Değiştirme", &format!("Kullanıcı: {}", username));
                ui.set_self_pw("".into());
                ui.set_self_pw_confirm("".into());
                // Otomatik girişte kayıtlı hash eski kalmasın.
                clear_login_settings();
                ui.set_status("Şifreniz güncellendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // set-user-password (Python "Şifre Yönetimi" admin sekmesi)
    let ui_weak_set_user_pw = ui.as_weak();
    ui.on_set_user_password(move || {
        let Some(ui) = ui_weak_set_user_pw.upgrade() else { return; };
        if !ui.get_can_manage_users() { ui.set_status("Admin yetkisi gerekli".into()); return; }
        let username = ui.get_admin_pw_target().to_string();
        let pw1 = ui.get_admin_pw().to_string();
        let pw2 = ui.get_admin_pw_confirm().to_string();
        if username.trim().is_empty() {
            ui.set_status("Lütfen bir kullanıcı adı girin".into());
            return;
        }
        if pw1.is_empty() {
            ui.set_status("Şifre boş olamaz!".into());
            return;
        }
        if pw1 != pw2 {
            ui.set_status("Şifreler uyuşmuyor!".into());
            return;
        }
        let hashed = hash_password(&pw1);
        let db_path = resolve_db_path();
        let result = (|| -> Result<usize, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.execute(
                "UPDATE users SET password=?1 WHERE username=?2",
                rusqlite::params![hashed, username],
            ).map_err(|e| e.to_string())
        })();
        match result {
            Ok(0) => ui.set_status("Şifre güncellenemedi (kullanıcı bulunamadı)".into()),
            Ok(_) => {
                log_action(
                    &ui.get_current_user(),
                    "Admin Şifre Güncelleme",
                    &format!("Kullanıcı: {} (admin tarafından değiştirildi)", username),
                );
                ui.set_admin_pw("".into());
                ui.set_admin_pw_confirm("".into());
                ui.set_status(format!("'{}' kullanıcısının şifresi güncellendi", username).into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    fn settings_path() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("IHALE_SETTINGS_PATH") {
            return std::path::PathBuf::from(p);
        }
        let base = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        base.join("settings.json")
    }

    fn load_settings_steps(username: &str) -> [bool; 8] {
        let mut out = [true; 8];
        let path = settings_path();
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(arr) = v.get(username).and_then(|x| x.as_array()) {
                    for (i, b) in arr.iter().enumerate().take(8) {
                        out[i] = b.as_bool().unwrap_or(true);
                    }
                }
            }
        }
        out
    }

    fn save_settings_steps(username: &str, steps: [bool; 8]) {
        let path = settings_path();
        let mut root = serde_json::json!({});
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                root = v;
            }
        }
        root[username] = serde_json::json!(steps.to_vec());
        if let Ok(s) = serde_json::to_string_pretty(&root) {
            let _ = std::fs::write(&path, s);
        }
    }

    // Column visibility settings (30 columns)
    fn load_column_settings(username: &str) -> [bool; 30] {
        // Default: minimum columns visible per Python min_indices
        let mut out = [false; 30];
        let min_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 28]; // Python parity
        for &idx in &min_indices {
            if idx < 30 { out[idx] = true; }
        }
        // "İşlem" column (29) always visible
        out[29] = true;

        let path = settings_path();
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(arr) = v.get(&format!("{}_cols", username)).and_then(|x| x.as_array()) {
                    for (i, val) in arr.iter().enumerate().take(30) {
                        out[i] = val.as_bool().unwrap_or(out[i]);
                    }
                }
            }
        }
        out
    }

    fn save_column_settings(username: &str, cols: [bool; 30]) {
        let path = settings_path();
        let mut root = serde_json::json!({});
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                root = v;
            }
        }
        root[&format!("{}_cols", username)] = serde_json::json!(cols.to_vec());
        if let Ok(s) = serde_json::to_string_pretty(&root) {
            let _ = std::fs::write(&path, s);
        }
    }

    // Minimum column indices (Python parity: IKN(0), Firma(1), İhale Adı(2), Parti Tarihi(7), Parti No(8), Miktar(9), Tutar(11))
    const MIN_COLUMN_INDICES: [usize; 7] = [0, 1, 2, 7, 8, 9, 11];

    fn apply_column_vis(ui: &MainWindow, cols: [bool; 30]) {
        ui.set_col_vis_0(cols[0]);
        ui.set_col_vis_1(cols[1]);
        ui.set_col_vis_2(cols[2]);
        ui.set_col_vis_3(cols[3]);
        ui.set_col_vis_4(cols[4]);
        ui.set_col_vis_5(cols[5]);
        ui.set_col_vis_6(cols[6]);
        ui.set_col_vis_7(cols[7]);
        ui.set_col_vis_8(cols[8]);
        ui.set_col_vis_9(cols[9]);
        ui.set_col_vis_10(cols[10]);
        ui.set_col_vis_11(cols[11]);
        ui.set_col_vis_12(cols[12]);
        ui.set_col_vis_13(cols[13]);
        ui.set_col_vis_14(cols[14]);
        ui.set_col_vis_15(cols[15]);
        ui.set_col_vis_16(cols[16]);
        ui.set_col_vis_17(cols[17]);
        ui.set_col_vis_18(cols[18]);
        ui.set_col_vis_19(cols[19]);
        ui.set_col_vis_20(cols[20]);
        ui.set_col_vis_21(cols[21]);
        ui.set_col_vis_22(cols[22]);
        ui.set_col_vis_23(cols[23]);
        ui.set_col_vis_24(cols[24]);
        ui.set_col_vis_25(cols[25]);
        ui.set_col_vis_26(cols[26]);
        ui.set_col_vis_27(cols[27]);
        ui.set_col_vis_28(cols[28]);
        ui.set_col_vis_29(cols[29]);
        ui.set_col_vis_action_group(
            cols[12] || cols[13] || cols[14] || cols[15] || cols[16]
                || cols[17] || cols[18] || cols[26] || cols[27],
        );
    }

    fn apply_user_context(ui: &MainWindow, user: &str, role: &str) {
        let can_manage = role == "admin";
        ui.set_can_manage_users(can_manage);
        ui.set_can_delete(role == "admin");
        ui.set_can_view_logs(role == "admin" || role == "editor");
        ui.set_current_user(user.into());
        ui.set_current_role(role.into());
        let steps = load_settings_steps(user);
        ui.set_card_step0(steps[0]);
        ui.set_card_step1(steps[1]);
        ui.set_card_step2(steps[2]);
        ui.set_card_step3(steps[3]);
        ui.set_card_step4(steps[4]);
        ui.set_card_step5(steps[5]);
        ui.set_card_step6(steps[6]);
        ui.set_card_step7(steps[7]);
        let cols = load_column_settings(user);
        apply_column_vis(ui, cols);
        presence_start(user, role);
        let now = chrono::Utc::now().timestamp();
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            let active: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM active_sessions WHERE last_seen_epoch >= ?1",
                    rusqlite::params![now - PRESENCE_TIMEOUT_SEC],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            ui.set_active_count(active.to_string().into());
        }
    }

    // open-settings
    let ui_weak_open_settings = ui.as_weak();
    ui.on_open_settings(move || {
        let Some(ui) = ui_weak_open_settings.upgrade() else { return; };
        let user = ui.get_current_user().to_string();
        // Load card step settings
        let steps = load_settings_steps(&user);
        ui.set_step0(steps[0]);
        ui.set_step1(steps[1]);
        ui.set_step2(steps[2]);
        ui.set_step3(steps[3]);
        ui.set_step4(steps[4]);
        ui.set_step5(steps[5]);
        ui.set_step6(steps[6]);
        ui.set_step7(steps[7]);
        // Load column visibility settings
        let cols = load_column_settings(&user);
        apply_column_vis(&ui, cols);
        refresh_theme_options(&ui);
        ui.set_settings_active_tab(0); // Default to Column Settings tab
        ui.set_settings_editing(true);
    });

    // close-settings
    let ui_weak_close_settings = ui.as_weak();
    ui.on_close_settings(move || {
        let Some(ui) = ui_weak_close_settings.upgrade() else { return; };
        ui.set_settings_editing(false);
    });

    // save-settings
    let ui_weak_save_settings = ui.as_weak();
    ui.on_save_settings(move || {
        let Some(ui) = ui_weak_save_settings.upgrade() else { return; };
        let user = ui.get_current_user().to_string();
        let steps = [
            ui.get_step0(),
            ui.get_step1(),
            ui.get_step2(),
            ui.get_step3(),
            ui.get_step4(),
            ui.get_step5(),
            ui.get_step6(),
            ui.get_step7(),
        ];
        save_settings_steps(&user, steps);
        ui.set_card_step0(steps[0]);
        ui.set_card_step1(steps[1]);
        ui.set_card_step2(steps[2]);
        ui.set_card_step3(steps[3]);
        ui.set_card_step4(steps[4]);
        ui.set_card_step5(steps[5]);
        ui.set_card_step6(steps[6]);
        ui.set_card_step7(steps[7]);
        // Save column visibility settings
        let cols = [
            ui.get_col_vis_0(), ui.get_col_vis_1(), ui.get_col_vis_2(), ui.get_col_vis_3(),
            ui.get_col_vis_4(), ui.get_col_vis_5(), ui.get_col_vis_6(), ui.get_col_vis_7(),
            ui.get_col_vis_8(), ui.get_col_vis_9(), ui.get_col_vis_10(), ui.get_col_vis_11(),
            ui.get_col_vis_12(), ui.get_col_vis_13(), ui.get_col_vis_14(), ui.get_col_vis_15(),
            ui.get_col_vis_16(), ui.get_col_vis_17(), ui.get_col_vis_18(), ui.get_col_vis_19(),
            ui.get_col_vis_20(), ui.get_col_vis_21(), ui.get_col_vis_22(), ui.get_col_vis_23(),
            ui.get_col_vis_24(), ui.get_col_vis_25(), ui.get_col_vis_26(), ui.get_col_vis_27(),
            ui.get_col_vis_28(), ui.get_col_vis_29(),
        ];
        save_column_settings(&user, cols);
        ui.set_settings_editing(false);
        ui.set_status("Ayarlar kaydedildi".into());
        // Trigger Tüm tab table refresh by calling apply-filter
        ui.invoke_apply_filter();
    });

    // Sözleşme Bilgileri / Firma / Log tabloları: başlığa tıklamayla sıralama.
    let ui_weak_sort_t = ui.as_weak();
    ui.on_sort_tenders(move |col| {
        let Some(ui) = ui_weak_sort_t.upgrade() else { return; };
        let desc = if ui.get_tender_sort_col() == col { !ui.get_tender_sort_desc() } else { false };
        ui.set_tender_sort_col(col);
        ui.set_tender_sort_desc(desc);
        let model = ui.get_tender_rows();
        let mut rows: Vec<TenderSummaryRow> = model_to_vec(&model);
        sort_tender_summary_rows(&mut rows, col, desc);
        ui.set_tender_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_p = ui.as_weak();
    ui.on_sort_parts(move |col| {
        let Some(ui) = ui_weak_sort_p.upgrade() else { return; };
        let desc = if ui.get_part_sort_col() == col { !ui.get_part_sort_desc() } else { false };
        ui.set_part_sort_col(col);
        ui.set_part_sort_desc(desc);
        let model = ui.get_part_rows();
        let mut rows: Vec<PartRow> = model_to_vec(&model);
        sort_part_rows(&mut rows, col, desc);
        ui.set_part_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_f = ui.as_weak();
    ui.on_sort_firms(move |col| {
        let Some(ui) = ui_weak_sort_f.upgrade() else { return; };
        let desc = if ui.get_firm_sort_col() == col { !ui.get_firm_sort_desc() } else { false };
        ui.set_firm_sort_col(col);
        ui.set_firm_sort_desc(desc);
        let model = ui.get_firm_rows();
        let mut rows: Vec<FirmRow> = model_to_vec(&model);
        sort_firm_rows(&mut rows, col, desc);
        ui.set_firm_summary_text(firm_summary_text(&rows).into());
        ui.set_firm_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_l = ui.as_weak();
    ui.on_sort_logs(move |col| {
        let Some(ui) = ui_weak_sort_l.upgrade() else { return; };
        let desc = if ui.get_log_sort_col() == col { !ui.get_log_sort_desc() } else { false };
        ui.set_log_sort_col(col);
        ui.set_log_sort_desc(desc);
        let model = ui.get_log_rows();
        let mut rows: Vec<LogRow> = model_to_vec(&model);
        sort_log_rows(&mut rows, col, desc);
        ui.set_log_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_fd = ui.as_weak();
    ui.on_sort_firm_detail(move |col| {
        let Some(ui) = ui_weak_sort_fd.upgrade() else { return; };
        let desc = if ui.get_firm_detail_sort_col() == col { !ui.get_firm_detail_sort_desc() } else { false };
        ui.set_firm_detail_sort_col(col);
        ui.set_firm_detail_sort_desc(desc);
        let model = ui.get_firm_detail_rows();
        let mut rows: Vec<FirmDetailRow> = model_to_vec(&model);
        sort_firm_detail_rows(&mut rows, col, desc);
        ui.set_firm_detail_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_d = ui.as_weak();
    ui.on_sort_details(move |col| {
        let Some(ui) = ui_weak_sort_d.upgrade() else { return; };
        let desc = if ui.get_detail_sort_col() == col { !ui.get_detail_sort_desc() } else { false };
        ui.set_detail_sort_col(col);
        ui.set_detail_sort_desc(desc);
        let model = ui.get_detail_rows();
        let mut rows: Vec<TenderRow> = model_to_vec(&model);
        sort_detail_rows(&mut rows, col, desc);
        ui.set_detail_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    let ui_weak_sort_au = ui.as_weak();
    ui.on_sort_active_users(move |col| {
        let Some(ui) = ui_weak_sort_au.upgrade() else { return; };
        let desc = if ui.get_active_users_sort_col() == col { !ui.get_active_users_sort_desc() } else { false };
        ui.set_active_users_sort_col(col);
        ui.set_active_users_sort_desc(desc);
        let model = ui.get_active_users_rows();
        let mut rows: Vec<ActiveUserRow> = model_to_vec(&model);
        sort_active_user_rows(&mut rows, col, desc);
        ui.set_active_users_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });

    // select-all-columns
    let ui_weak_sel_all_cols = ui.as_weak();
    ui.on_select_all_columns(move || {
        let Some(ui) = ui_weak_sel_all_cols.upgrade() else { return; };
        for i in 0..30 {
            match i {
                0 => ui.set_col_vis_0(true),
                1 => ui.set_col_vis_1(true),
                2 => ui.set_col_vis_2(true),
                3 => ui.set_col_vis_3(true),
                4 => ui.set_col_vis_4(true),
                5 => ui.set_col_vis_5(true),
                6 => ui.set_col_vis_6(true),
                7 => ui.set_col_vis_7(true),
                8 => ui.set_col_vis_8(true),
                9 => ui.set_col_vis_9(true),
                10 => ui.set_col_vis_10(true),
                11 => ui.set_col_vis_11(true),
                12 => ui.set_col_vis_12(true),
                13 => ui.set_col_vis_13(true),
                14 => ui.set_col_vis_14(true),
                15 => ui.set_col_vis_15(true),
                16 => ui.set_col_vis_16(true),
                17 => ui.set_col_vis_17(true),
                18 => ui.set_col_vis_18(true),
                19 => ui.set_col_vis_19(true),
                20 => ui.set_col_vis_20(true),
                21 => ui.set_col_vis_21(true),
                22 => ui.set_col_vis_22(true),
                23 => ui.set_col_vis_23(true),
                24 => ui.set_col_vis_24(true),
                25 => ui.set_col_vis_25(true),
                26 => ui.set_col_vis_26(true),
                27 => ui.set_col_vis_27(true),
                28 => ui.set_col_vis_28(true),
                29 => ui.set_col_vis_29(true),
                _ => {}
            }
        }
        ui.set_col_vis_action_group(true);
    });

    // select-min-columns
    let ui_weak_sel_min_cols = ui.as_weak();
    ui.on_select_min_columns(move || {
        let Some(ui) = ui_weak_sel_min_cols.upgrade() else { return; };
        // First set all to false
        for i in 0..30 {
            match i {
                0 => ui.set_col_vis_0(false),
                1 => ui.set_col_vis_1(false),
                2 => ui.set_col_vis_2(false),
                3 => ui.set_col_vis_3(false),
                4 => ui.set_col_vis_4(false),
                5 => ui.set_col_vis_5(false),
                6 => ui.set_col_vis_6(false),
                7 => ui.set_col_vis_7(false),
                8 => ui.set_col_vis_8(false),
                9 => ui.set_col_vis_9(false),
                10 => ui.set_col_vis_10(false),
                11 => ui.set_col_vis_11(false),
                12 => ui.set_col_vis_12(false),
                13 => ui.set_col_vis_13(false),
                14 => ui.set_col_vis_14(false),
                15 => ui.set_col_vis_15(false),
                16 => ui.set_col_vis_16(false),
                17 => ui.set_col_vis_17(false),
                18 => ui.set_col_vis_18(false),
                19 => ui.set_col_vis_19(false),
                20 => ui.set_col_vis_20(false),
                21 => ui.set_col_vis_21(false),
                22 => ui.set_col_vis_22(false),
                23 => ui.set_col_vis_23(false),
                24 => ui.set_col_vis_24(false),
                25 => ui.set_col_vis_25(false),
                26 => ui.set_col_vis_26(false),
                27 => ui.set_col_vis_27(false),
                28 => ui.set_col_vis_28(false),
                29 => ui.set_col_vis_29(true), // İşlem column always visible
                _ => {}
            }
        }
        // Then set minimum columns to true (Python parity: IKN(0), Firma(1), İhale Adı(2), Parti Tarihi(7), Parti No(8), Miktar(9), Tutar(11))
        ui.set_col_vis_0(true);  // IKN
        ui.set_col_vis_1(true);  // Firma
        ui.set_col_vis_2(true);  // İhale Adı
        ui.set_col_vis_7(true);  // Parti Tarihi
        ui.set_col_vis_8(true);  // Parti No
        ui.set_col_vis_9(true);  // Miktar
        ui.set_col_vis_11(true); // Tutar
        ui.set_col_vis_29(true); // İşlem (always)
        ui.set_col_vis_action_group(false);
    });

    // set-all-card-steps
    let ui_weak_set_all_card = ui.as_weak();
    ui.on_set_all_card_steps(move |checked: bool| {
        let Some(ui) = ui_weak_set_all_card.upgrade() else { return; };
        ui.set_step0(checked);
        ui.set_step1(checked);
        ui.set_step2(checked);
        ui.set_step3(checked);
        ui.set_step4(checked);
        ui.set_step5(checked);
        ui.set_step6(checked);
        ui.set_step7(checked);
    });

    // select-default-card-steps
    let ui_weak_sel_def_card = ui.as_weak();
    ui.on_select_default_card_steps(move || {
        let Some(ui) = ui_weak_sel_def_card.upgrade() else { return; };
        // Python default: all except Heyet Başkanına Haber Verildi (index 1, step1) and Fatura Kesildi (index 12, step5)
        // Wait, let me check Python: gizlenecek = [19, 12]   # Heyet Başkanına Haber Verildi, Fatura Kesildi
        // PROCESS_STEPS indices: 0=Ambar, 1=Heyet, 2=Test B., 3=Test S., 4=Rapor, 5=Kabul, 6=Fatura, 7=Ödeme
        ui.set_step0(true);   // Ambar
        ui.set_step1(false);  // Heyet (hidden by default)
        ui.set_step2(true);   // Test B.
        ui.set_step3(true);   // Test S.
        ui.set_step4(true);   // Rapor
        ui.set_step5(true);   // Kabul
        ui.set_step6(false);  // Fatura (hidden by default)
        ui.set_step7(true);   // Ödeme
    });

    // load-column-settings (manual reload)
    let ui_weak_load_cols = ui.as_weak();
    ui.on_load_column_settings(move || {
        let Some(ui) = ui_weak_load_cols.upgrade() else { return; };
        let user = ui.get_current_user().to_string();
        let cols = load_column_settings(&user);
        apply_column_vis(&ui, cols);
    });

    // load-card-step-settings (manual reload)
    let ui_weak_load_card = ui.as_weak();
    ui.on_load_card_step_settings(move || {
        let Some(ui) = ui_weak_load_card.upgrade() else { return; };
        let user = ui.get_current_user().to_string();
        let steps = load_settings_steps(&user);
        ui.set_step0(steps[0]);
        ui.set_step1(steps[1]);
        ui.set_step2(steps[2]);
        ui.set_step3(steps[3]);
        ui.set_step4(steps[4]);
        ui.set_step5(steps[5]);
        ui.set_step6(steps[6]);
        ui.set_step7(steps[7]);
    });

    // Lab functions
    fn load_labs_list() -> Result<Vec<String>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare("SELECT name FROM labs ORDER BY name").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn load_labs_list_tr() -> Result<Vec<String>, String> {
        // Load labs and sort with Turkish alphabetical order
        let mut labs = load_labs_list()?;
        
        // Turkish alphabet order for sorting
        let tr_alphabet = "AaBbCcÇçDdEeFfGgĞğHhIıİiJjKkLlMmNnOoÖöPpRrSsŞşTtUuÜüVvYyZz";
        let tr_key_map: std::collections::HashMap<char, usize> = tr_alphabet.chars().enumerate().map(|(i, c)| (c, i)).collect();
        
        labs.sort_by(|a, b| {
            let a_key: Vec<usize> = a.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            let b_key: Vec<usize> = b.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            a_key.cmp(&b_key)
        });
        
        Ok(labs)
    }

    // load-labs callback
    let ui_weak_load_labs = ui.as_weak();
    ui.on_load_labs(move || {
        let Some(ui) = ui_weak_load_labs.upgrade() else { return; };
        match load_labs_list_tr() {
            Ok(labs) => {
                let model: Vec<LabItem> = labs.into_iter().enumerate().map(|(i, name)| LabItem {
                    name: name.into(),
                    index: i as i32,
                }).collect();
                ui.set_lab_list(slint::ModelRc::new(slint::VecModel::from(model)));
                ui.set_status("Laboratuvar listesi yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // add-lab callback
    let ui_weak_add_lab = ui.as_weak();
    ui.on_add_lab(move || {
        let Some(ui) = ui_weak_add_lab.upgrade() else { return; };
        let name = ui.get_lab_input_text().trim().to_string();
        if name.is_empty() {
            ui.set_status("Laboratuvar adı boş olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("INSERT INTO labs (name) VALUES (?)", [&name]).is_ok() {
                ui.set_lab_input_text("".into());
                // Reload labs
                if let Ok(labs) = load_labs_list_tr() {
                    let model: Vec<LabItem> = labs.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_lab_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Laboratuvar '{}' eklendi", name).into());
            } else {
                ui.set_status("HATA: Laboratuvar eklenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // edit-lab callback
    let ui_weak_edit_lab = ui.as_weak();
    ui.on_edit_lab(move || {
        let Some(ui) = ui_weak_edit_lab.upgrade() else { return; };
        let selected_shared = ui.get_lab_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Düzenlenecek laboratuvar seçilmedi".into());
            return;
        }
        // For simplicity, we'll use the input text as the new name
        let new_name = ui.get_lab_input_text().trim().to_string();
        if new_name.is_empty() || new_name == selected {
            ui.set_status("Yeni ad boş veya aynı olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("UPDATE labs SET name = ? WHERE name = ?", [&new_name, &selected]).is_ok() {
                ui.set_lab_input_text("".into());
                // Reload labs
                if let Ok(labs) = load_labs_list_tr() {
                    let model: Vec<LabItem> = labs.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_lab_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Laboratuvar '{}' -> '{}' güncellendi", selected, new_name).into());
            } else {
                ui.set_status("HATA: Laboratuvar güncellenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // delete-lab callback
    let ui_weak_delete_lab = ui.as_weak();
    ui.on_delete_lab(move || {
        let Some(ui) = ui_weak_delete_lab.upgrade() else { return; };
        let selected_shared = ui.get_lab_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Silinecek laboratuvar seçilmedi".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("DELETE FROM labs WHERE name = ?", [&selected]).is_ok() {
                ui.set_lab_input_text("".into());
                // Reload labs
                if let Ok(labs) = load_labs_list_tr() {
                    let model: Vec<LabItem> = labs.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_lab_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Laboratuvar '{}' silindi", selected).into());
            } else {
                ui.set_status("HATA: Laboratuvar silinemedi".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // select-lab callback
    let ui_weak_select_lab = ui.as_weak();
    ui.on_select_lab(move |name: slint::SharedString| {
        let Some(ui) = ui_weak_select_lab.upgrade() else { return; };
        let name_str = name.to_string();
        ui.set_lab_selected_name(name.clone());
        ui.set_lab_input_text(name_str.clone().into());
        ui.set_status(format!("Seçili laboratuvar: {}", name_str).into());
    });

    // ===== İhale Türü (ihale_turu_list) =====
    fn load_turu_list() -> Result<Vec<String>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare("SELECT name FROM ihale_turu_list ORDER BY name").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn load_turu_list_tr() -> Result<Vec<String>, String> {
        let mut vals = load_turu_list()?;
        let tr_alphabet = "AaBbCcÇçDdEeFfGgĞğHhIıİiJjKkLlMmNnOoÖöPpRrSsŞşTtUuÜüVvYyZz";
        let tr_key_map: std::collections::HashMap<char, usize> = tr_alphabet.chars().enumerate().map(|(i, c)| (c, i)).collect();
        vals.sort_by(|a, b| {
            let a_key: Vec<usize> = a.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            let b_key: Vec<usize> = b.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            a_key.cmp(&b_key)
        });
        Ok(vals)
    }

    // load-turu callback
    let ui_weak_load_turu = ui.as_weak();
    ui.on_load_turu(move || {
        let Some(ui) = ui_weak_load_turu.upgrade() else { return; };
        match load_turu_list_tr() {
            Ok(list) => {
                let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, name)| LabItem {
                    name: name.into(),
                    index: i as i32,
                }).collect();
                ui.set_turu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                ui.set_status("İhale türü listesi yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // add-turu callback
    let ui_weak_add_turu = ui.as_weak();
    ui.on_add_turu(move || {
        let Some(ui) = ui_weak_add_turu.upgrade() else { return; };
        let name = ui.get_turu_input_text().trim().to_string();
        if name.is_empty() {
            ui.set_status("İhale türü adı boş olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("INSERT INTO ihale_turu_list (name) VALUES (?)", [&name]).is_ok() {
                ui.set_turu_input_text("".into());
                if let Ok(list) = load_turu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_turu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale türü '{}' eklendi", name).into());
            } else {
                ui.set_status("HATA: İhale türü eklenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // edit-turu callback
    let ui_weak_edit_turu = ui.as_weak();
    ui.on_edit_turu(move || {
        let Some(ui) = ui_weak_edit_turu.upgrade() else { return; };
        let selected_shared = ui.get_turu_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Düzenlenecek ihale türü seçilmedi".into());
            return;
        }
        let new_name = ui.get_turu_input_text().trim().to_string();
        if new_name.is_empty() || new_name == selected {
            ui.set_status("Yeni ad boş veya aynı olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("UPDATE ihale_turu_list SET name = ? WHERE name = ?", [&new_name, &selected]).is_ok() {
                ui.set_turu_input_text("".into());
                if let Ok(list) = load_turu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_turu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale türü '{}' -> '{}' güncellendi", selected, new_name).into());
            } else {
                ui.set_status("HATA: İhale türü güncellenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // delete-turu callback
    let ui_weak_delete_turu = ui.as_weak();
    ui.on_delete_turu(move || {
        let Some(ui) = ui_weak_delete_turu.upgrade() else { return; };
        let selected_shared = ui.get_turu_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Silinecek ihale türü seçilmedi".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("DELETE FROM ihale_turu_list WHERE name = ?", [&selected]).is_ok() {
                ui.set_turu_input_text("".into());
                if let Ok(list) = load_turu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_turu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale türü '{}' silindi", selected).into());
            } else {
                ui.set_status("HATA: İhale türü silinemedi".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // select-turu callback
    let ui_weak_select_turu = ui.as_weak();
    ui.on_select_turu(move |name: slint::SharedString| {
        let Some(ui) = ui_weak_select_turu.upgrade() else { return; };
        let name_str = name.to_string();
        ui.set_turu_selected_name(name.clone());
        ui.set_turu_input_text(name_str.clone().into());
        ui.set_status(format!("Seçili ihale türü: {}", name_str).into());
    });

    // ===== İhale Usulü (ihale_usulu_list) =====
    fn load_usulu_list() -> Result<Vec<String>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare("SELECT name FROM ihale_usulu_list ORDER BY name").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn load_usulu_list_tr() -> Result<Vec<String>, String> {
        let mut vals = load_usulu_list()?;
        let tr_alphabet = "AaBbCcÇçDdEeFfGgĞğHhIıİiJjKkLlMmNnOoÖöPpRrSsŞşTtUuÜüVvYyZz";
        let tr_key_map: std::collections::HashMap<char, usize> = tr_alphabet.chars().enumerate().map(|(i, c)| (c, i)).collect();
        vals.sort_by(|a, b| {
            let a_key: Vec<usize> = a.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            let b_key: Vec<usize> = b.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            a_key.cmp(&b_key)
        });
        Ok(vals)
    }

    // load-usulu callback
    let ui_weak_load_usulu = ui.as_weak();
    ui.on_load_usulu(move || {
        let Some(ui) = ui_weak_load_usulu.upgrade() else { return; };
        match load_usulu_list_tr() {
            Ok(list) => {
                let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, name)| LabItem {
                    name: name.into(),
                    index: i as i32,
                }).collect();
                ui.set_usulu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                ui.set_status("İhale usulü listesi yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // add-usulu callback
    let ui_weak_add_usulu = ui.as_weak();
    ui.on_add_usulu(move || {
        let Some(ui) = ui_weak_add_usulu.upgrade() else { return; };
        let name = ui.get_usulu_input_text().trim().to_string();
        if name.is_empty() {
            ui.set_status("İhale usulü adı boş olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("INSERT INTO ihale_usulu_list (name) VALUES (?)", [&name]).is_ok() {
                ui.set_usulu_input_text("".into());
                if let Ok(list) = load_usulu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_usulu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale usulü '{}' eklendi", name).into());
            } else {
                ui.set_status("HATA: İhale usulü eklenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // edit-usulu callback
    let ui_weak_edit_usulu = ui.as_weak();
    ui.on_edit_usulu(move || {
        let Some(ui) = ui_weak_edit_usulu.upgrade() else { return; };
        let selected_shared = ui.get_usulu_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Düzenlenecek ihale usulü seçilmedi".into());
            return;
        }
        let new_name = ui.get_usulu_input_text().trim().to_string();
        if new_name.is_empty() || new_name == selected {
            ui.set_status("Yeni ad boş veya aynı olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("UPDATE ihale_usulu_list SET name = ? WHERE name = ?", [&new_name, &selected]).is_ok() {
                ui.set_usulu_input_text("".into());
                if let Ok(list) = load_usulu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_usulu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale usulü '{}' -> '{}' güncellendi", selected, new_name).into());
            } else {
                ui.set_status("HATA: İhale usulü güncellenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // delete-usulu callback
    let ui_weak_delete_usulu = ui.as_weak();
    ui.on_delete_usulu(move || {
        let Some(ui) = ui_weak_delete_usulu.upgrade() else { return; };
        let selected_shared = ui.get_usulu_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Silinecek ihale usulü seçilmedi".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("DELETE FROM ihale_usulu_list WHERE name = ?", [&selected]).is_ok() {
                ui.set_usulu_input_text("".into());
                if let Ok(list) = load_usulu_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_usulu_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("İhale usulü '{}' silindi", selected).into());
            } else {
                ui.set_status("HATA: İhale usulü silinemedi".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // select-usulu callback
    let ui_weak_select_usulu = ui.as_weak();
    ui.on_select_usulu(move |name: slint::SharedString| {
        let Some(ui) = ui_weak_select_usulu.upgrade() else { return; };
        let name_str = name.to_string();
        ui.set_usulu_selected_name(name.clone());
        ui.set_usulu_input_text(name_str.clone().into());
        ui.set_status(format!("Seçili ihale usulü: {}", name_str).into());
    });

    // ===== Ambarlar (ambarlar) =====
    fn load_ambar_list() -> Result<Vec<String>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare("SELECT name FROM ambarlar ORDER BY name").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn load_ambar_list_tr() -> Result<Vec<String>, String> {
        let mut vals = load_ambar_list()?;
        let tr_alphabet = "AaBbCcÇçDdEeFfGgĞğHhIıİiJjKkLlMmNnOoÖöPpRrSsŞşTtUuÜüVvYyZz";
        let tr_key_map: std::collections::HashMap<char, usize> = tr_alphabet.chars().enumerate().map(|(i, c)| (c, i)).collect();
        vals.sort_by(|a, b| {
            let a_key: Vec<usize> = a.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            let b_key: Vec<usize> = b.chars().map(|c| tr_key_map.get(&c).copied().unwrap_or(c as usize)).collect();
            a_key.cmp(&b_key)
        });
        Ok(vals)
    }

    // load-ambar callback
    let ui_weak_load_ambar = ui.as_weak();
    ui.on_load_ambar(move || {
        let Some(ui) = ui_weak_load_ambar.upgrade() else { return; };
        match load_ambar_list_tr() {
            Ok(list) => {
                let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, name)| LabItem {
                    name: name.into(),
                    index: i as i32,
                }).collect();
                ui.set_ambar_list(slint::ModelRc::new(slint::VecModel::from(model)));
                ui.set_status("Ambar listesi yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // add-ambar callback
    let ui_weak_add_ambar = ui.as_weak();
    ui.on_add_ambar(move || {
        let Some(ui) = ui_weak_add_ambar.upgrade() else { return; };
        let name = ui.get_ambar_input_text().trim().to_string();
        if name.is_empty() {
            ui.set_status("Ambar adı boş olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("INSERT INTO ambarlar (name) VALUES (?)", [&name]).is_ok() {
                ui.set_ambar_input_text("".into());
                if let Ok(list) = load_ambar_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_ambar_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Ambar '{}' eklendi", name).into());
            } else {
                ui.set_status("HATA: Ambar eklenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // edit-ambar-item callback
    let ui_weak_edit_ambar = ui.as_weak();
    ui.on_edit_ambar_item(move || {
        let Some(ui) = ui_weak_edit_ambar.upgrade() else { return; };
        let selected_shared = ui.get_ambar_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Düzenlenecek ambar seçilmedi".into());
            return;
        }
        let new_name = ui.get_ambar_input_text().trim().to_string();
        if new_name.is_empty() || new_name == selected {
            ui.set_status("Yeni ad boş veya aynı olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("UPDATE ambarlar SET name = ? WHERE name = ?", [&new_name, &selected]).is_ok() {
                ui.set_ambar_input_text("".into());
                if let Ok(list) = load_ambar_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_ambar_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Ambar '{}' -> '{}' güncellendi", selected, new_name).into());
            } else {
                ui.set_status("HATA: Ambar güncellenemedi (zaten var olabilir)".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // delete-ambar callback
    let ui_weak_delete_ambar = ui.as_weak();
    ui.on_delete_ambar(move || {
        let Some(ui) = ui_weak_delete_ambar.upgrade() else { return; };
        let selected_shared = ui.get_ambar_selected_name();
        let selected = selected_shared.to_string();
        if selected.is_empty() {
            ui.set_status("Silinecek ambar seçilmedi".into());
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            if conn.execute("DELETE FROM ambarlar WHERE name = ?", [&selected]).is_ok() {
                ui.set_ambar_input_text("".into());
                if let Ok(list) = load_ambar_list_tr() {
                    let model: Vec<LabItem> = list.into_iter().enumerate().map(|(i, n)| LabItem {
                        name: n.into(),
                        index: i as i32,
                    }).collect();
                    ui.set_ambar_list(slint::ModelRc::new(slint::VecModel::from(model)));
                }
                ui.set_status(format!("Ambar '{}' silindi", selected).into());
            } else {
                ui.set_status("HATA: Ambar silinemedi".into());
            }
        } else {
            ui.set_status("HATA: Veritabanı bağlantı hatası".into());
        }
    });

    // select-ambar callback
    let ui_weak_select_ambar = ui.as_weak();
    ui.on_select_ambar(move |name: slint::SharedString| {
        let Some(ui) = ui_weak_select_ambar.upgrade() else { return; };
        let name_str = name.to_string();
        ui.set_ambar_selected_name(name.clone());
        ui.set_ambar_input_text(name_str.clone().into());
        ui.set_status(format!("Seçili ambar: {}", name_str).into());
    });

    // ===== Yedek Yönetimi =====
    fn get_backup_dir() -> std::path::PathBuf {
        let db_path = resolve_db_path();
        let mut base = std::path::PathBuf::from(db_path);
        base.pop(); // remove filename
        base.push("Yedekler");
        std::fs::create_dir_all(&base).ok();
        base
    }

    fn load_backup_list() -> Result<Vec<BackupItem>, String> {
        let backup_dir = get_backup_dir();
        let mut items = Vec::new();
        if backup_dir.exists() {
            let mut entries: Vec<_> = std::fs::read_dir(&backup_dir)
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().map_or(false, |ext| ext == "db"))
                .collect();
            // Sort by modification time, newest first
            entries.sort_by(|a, b| {
                let a_time = a.metadata().and_then(|m| m.modified()).ok();
                let b_time = b.metadata().and_then(|m| m.modified()).ok();
                b_time.cmp(&a_time)
            });
            for (i, entry) in entries.into_iter().enumerate() {
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    let metadata = entry.metadata().map_err(|e| e.to_string())?;
                    let size_kb = metadata.len() / 1024;
                    let mtime = metadata.modified().map_err(|e| e.to_string())?;
                    let datetime: chrono::DateTime<chrono::Local> = mtime.into();
                    let display = format!("[{}] {} ({} KB)", datetime.format("%d.%m.%Y %H:%M"), name, size_kb);
                    items.push(BackupItem {
                        name: name.into(),
                        display: display.into(),
                        index: i as i32,
                    });
                }
            }
        }
        Ok(items)
    }

    // load-backup callback
    let ui_weak_load_backup = ui.as_weak();
    ui.on_load_backup(move || {
        let Some(ui) = ui_weak_load_backup.upgrade() else { return; };
        match load_backup_list() {
            Ok(list) => {
                ui.set_backup_list(slint::ModelRc::new(slint::VecModel::from(list)));
                ui.set_status("Yedek listesi yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // do-backup callback
    let ui_weak_do_backup = ui.as_weak();
    ui.on_do_backup(move || {
        let Some(ui) = ui_weak_do_backup.upgrade() else { return; };
        let backup_dir = get_backup_dir();
        let db_path = resolve_db_path();
        let timestamp = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S");
        let backup_file = backup_dir.join(format!("veriler_yedek_{}.db", timestamp));
        if let Err(e) = std::fs::copy(&db_path, &backup_file) {
            ui.set_status(format!("Yedekleme hatası: {}", e).into());
            return;
        }
        // Log the backup
        log_action("Manuel Yedekleme", &format!("Dosya: {}", backup_file.display()), "");
        ui.set_status(format!("Yedek alındı: {}", backup_file.display()).into());
        // Reload list
        if let Ok(list) = load_backup_list() {
            ui.set_backup_list(slint::ModelRc::new(slint::VecModel::from(list)));
        }
    });

    // select-backup callback
    let ui_weak_select_backup = ui.as_weak();
    ui.on_select_backup(move |name: slint::SharedString| {
        let Some(ui) = ui_weak_select_backup.upgrade() else { return; };
        let name_str = name.to_string();
        ui.set_backup_selected_name(name.clone());
        ui.set_status(format!("Seçili yedek: {}", name_str).into());
    });

    // restore-backup callback
    let ui_weak_restore_backup = ui.as_weak();
    let ui_weak_restore_backup2 = ui.as_weak(); // Separate weak ref for backup creation
    ui.on_restore_backup(move || {
        let Some(ui) = ui_weak_restore_backup.upgrade() else { return; };
        let selected = ui.get_backup_selected_name().to_string();
        if selected.is_empty() {
            ui.set_status("Lütfen bir yedek dosyası seçin.".into());
            return;
        }
        // First create a safety backup of current DB
        let backup_dir = get_backup_dir();
        let db_path = resolve_db_path();
        let safety_ts = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S");
        let safety_backup = backup_dir.join(format!("veriler_önce_geri_yükleme_{}.db", safety_ts));
        if let Err(e) = std::fs::copy(&db_path, &safety_backup) {
            ui.set_status(format!("Güvenlik yedeği alınamadı: {}", e).into());
            return;
        }
        
        let backup_path = backup_dir.join(&selected);
        if !backup_path.exists() {
            ui.set_status("Dosya bulunamadı.".into());
            return;
        }
        if let Err(e) = std::fs::copy(&db_path, &safety_backup) {
            ui.set_status(format!("Güvenlik yedeği alınamadı: {}", e).into());
            return;
        }
        
        if let Err(e) = std::fs::copy(&backup_path, &db_path) {
            ui.set_status(format!("Geri yükleme hatası: {}", e).into());
            return;
        }
        log_action("Yedek Geri Yükleme", &format!("Dosya: {}", selected), "");
        ui.set_status("Veritabanı geri yüklendi. Uygulama yeniden başlatılmalı.".into());
    });

    // delete-backup callback
    let ui_weak_delete_backup = ui.as_weak();
    ui.on_delete_backup(move || {
        let Some(ui) = ui_weak_delete_backup.upgrade() else { return; };
        let selected = ui.get_backup_selected_name().to_string();
        if selected.is_empty() {
            return;
        }
        let backup_dir = get_backup_dir();
        let backup_path = backup_dir.join(&selected);
        if let Err(e) = std::fs::remove_file(&backup_path) {
            ui.set_status(format!("Silme hatası: {}", e).into());
            return;
        }
        ui.set_status(format!("Yedek '{}' silindi", selected).into());
        // Reload list
        if let Ok(list) = load_backup_list() {
            ui.set_backup_list(slint::ModelRc::new(slint::VecModel::from(list)));
        }
    });

    fn load_firm_summary() -> Result<Vec<FirmRow>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare("SELECT \"Yuklenici Firma\", \"IKN\", \"Ihale Adi\", \"Parti Tutari\" FROM data")
            .map_err(|e| e.to_string())?;
        let mut qrows = stmt.query([]).map_err(|e| e.to_string())?;
        // aggregate by firma
        use std::collections::BTreeMap;
        let mut firms: BTreeMap<String, (std::collections::BTreeSet<(String, String)>, i64, f64)> =
            BTreeMap::new();
        while let Some(r) = qrows.next().map_err(|e| e.to_string())? {
            let firma = r.get::<_, Option<String>>(0).unwrap_or(None).unwrap_or_default();
            let ikn = r.get::<_, Option<String>>(1).unwrap_or(None).unwrap_or_default();
            let ihale = r.get::<_, Option<String>>(2).unwrap_or(None).unwrap_or_default();
            let tutar = value_to_f64(r.get_ref(3).map(|v| v.into()).unwrap_or(rusqlite::types::Value::Null));
            let key = if firma.trim().is_empty() { "(Boş)".to_string() } else { firma };
            let entry = firms.entry(key).or_insert_with(|| (std::collections::BTreeSet::new(), 0, 0.0));
            entry.0.insert((ikn, ihale));
            entry.1 += 1;
            entry.2 += tutar;
        }
        let mut out = Vec::new();
        for (name, (tenders, part_count, volume)) in firms {
            out.push(FirmRow {
                name: name.into(),
                tender_count: tenders.len().to_string().into(),
                part_count: part_count.to_string().into(),
                volume: fmt_money(volume).into(),
            });
        }
        Ok(out)
    }

    // Firma Özetleri: arama sırasında tüm satırlar korunur, görünüm her tuşta yeniden kurulur.
    let firm_all_cache: Rc<RefCell<Vec<FirmRow>>> = Rc::new(RefCell::new(Vec::new()));

    // load-firm-summary (tab içi)
    let cache_load_fs = firm_all_cache.clone();
    let ui_weak_load_fs = ui.as_weak();
    ui.on_load_firm_summary(move || {
        let Some(ui) = ui_weak_load_fs.upgrade() else { return; };
        match load_firm_summary() {
            Ok(all) => {
                let total = all.len();
                *cache_load_fs.borrow_mut() = all;
                let rows = {
                    let all_ref = cache_load_fs.borrow();
                    firm_rows_for_search(
                        all_ref.as_slice(),
                        ui.get_firm_search_text().as_str(),
                        ui.get_firm_sort_col(),
                        ui.get_firm_sort_desc(),
                    )
                };
                let n = rows.len();
                ui.set_firm_summary_text(firm_summary_text(&rows).into());
                ui.set_firm_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
                let sayim = if n == total {
                    format!("{} firma özeti yüklendi", n)
                } else {
                    format!("{} / {} firma özeti", n, total)
                };
                ui.set_status(format!("{} (DB: {})", sayim, resolve_db_path()).into());
            }
            Err(e) => ui.set_status(format!("HATA: {} (DB: {})", e, resolve_db_path()).into()),
        }
    });

    // filter-firms (Firma Özetleri arama çubuğu)
    let cache_filter_fs = firm_all_cache.clone();
    let ui_weak_filter_fs = ui.as_weak();
    ui.on_filter_firms(move || {
        let Some(ui) = ui_weak_filter_fs.upgrade() else { return; };
        let (rows, total) = {
            let all_ref = cache_filter_fs.borrow();
            let rows = firm_rows_for_search(
                all_ref.as_slice(),
                ui.get_firm_search_text().as_str(),
                ui.get_firm_sort_col(),
                ui.get_firm_sort_desc(),
            );
            (rows, all_ref.len())
        };
        let n = rows.len();
        ui.set_firm_summary_text(firm_summary_text(&rows).into());
        ui.set_firm_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        let sayim = if n == total {
            format!("{} firma özeti", n)
        } else {
            format!("{} / {} firma özeti", n, total)
        };
        ui.set_status(sayim.into());
    });

    // open-firm-summary
    let cache_open_fs = firm_all_cache.clone();
    let ui_weak_open_fs = ui.as_weak();
    ui.on_open_firm_summary(move || {
        let Some(ui) = ui_weak_open_fs.upgrade() else { return; };
        match load_firm_summary() {
            Ok(all) => {
                *cache_open_fs.borrow_mut() = all;
                let rows = {
                    let all_ref = cache_open_fs.borrow();
                    firm_rows_for_search(
                        all_ref.as_slice(),
                        ui.get_firm_search_text().as_str(),
                        ui.get_firm_sort_col(),
                        ui.get_firm_sort_desc(),
                    )
                };
                let model = slint::ModelRc::new(slint::VecModel::from(rows));
                ui.set_firm_rows(model);
                ui.set_firm_summary_editing(true);
                ui.set_status("Firma özetleri yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // close-firm-summary
    let ui_weak_close_fs = ui.as_weak();
    ui.on_close_firm_summary(move || {
        let Some(ui) = ui_weak_close_fs.upgrade() else { return; };
        ui.set_firm_summary_editing(false);
    });

    fn load_log_rows() -> Result<Vec<LogRow>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare("SELECT timestamp, user, action, details FROM logs ORDER BY id DESC LIMIT 500")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LogRow {
                    timestamp: r.get::<_, Option<String>>(0)?.unwrap_or_default().into(),
                    user: r.get::<_, Option<String>>(1)?.unwrap_or_default().into(),
                    action: r.get::<_, Option<String>>(2)?.unwrap_or_default().into(),
                    details: r.get::<_, Option<String>>(3)?.unwrap_or_default().into(),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // İşlem Kayıtları: arama sırasında tüm satırlar korunur, görünüm her tuşta yeniden kurulur.
    let log_all_cache: Rc<RefCell<Vec<LogRow>>> = Rc::new(RefCell::new(Vec::new()));

    // load-log
    let cache_load_log = log_all_cache.clone();
    let ui_weak_load_log = ui.as_weak();
    ui.on_load_log(move || {
        let Some(ui) = ui_weak_load_log.upgrade() else { return; };
        if !ui.get_can_view_logs() {
            ui.set_status("İşlem kayıtları için yetki gerekli".into());
            return;
        }
        match load_log_rows() {
            Ok(all) => {
                let total = all.len();
                *cache_load_log.borrow_mut() = all;
                let rows = {
                    let all_ref = cache_load_log.borrow();
                    log_rows_for_search(
                        all_ref.as_slice(),
                        ui.get_log_search_text().as_str(),
                        ui.get_log_sort_col(),
                        ui.get_log_sort_desc(),
                    )
                };
                let n = rows.len();
                let model = slint::ModelRc::new(slint::VecModel::from(rows));
                ui.set_log_rows(model);
                let sayim = if n == total {
                    format!("{} log kaydı", n)
                } else {
                    format!("{} / {} log kaydı", n, total)
                };
                ui.set_status(sayim.into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // filter-logs (İşlem Kayıtları arama çubuğu)
    let cache_filter_log = log_all_cache.clone();
    let ui_weak_filter_log = ui.as_weak();
    ui.on_filter_logs(move || {
        let Some(ui) = ui_weak_filter_log.upgrade() else { return; };
        if !ui.get_can_view_logs() {
            return;
        }
        let (rows, total) = {
            let all_ref = cache_filter_log.borrow();
            let rows = log_rows_for_search(
                all_ref.as_slice(),
                ui.get_log_search_text().as_str(),
                ui.get_log_sort_col(),
                ui.get_log_sort_desc(),
            );
            (rows, all_ref.len())
        };
        let n = rows.len();
        ui.set_log_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        let sayim = if n == total {
            format!("{} log kaydı", n)
        } else {
            format!("{} / {} log kaydı", n, total)
        };
        ui.set_status(sayim.into());
    });

    // open-log (legacy hook)
    let ui_weak_open_log = ui.as_weak();
    ui.on_open_log(move || {
        let Some(ui) = ui_weak_open_log.upgrade() else { return; };
        ui.invoke_load_log();
    });

    // close-log
    let ui_weak_close_log = ui.as_weak();
    ui.on_close_log(move || {
        let Some(ui) = ui_weak_close_log.upgrade() else { return; };
        ui.set_log_editing(false);
    });

    fn load_active_users() -> Result<Vec<ActiveUserRow>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut stmt = conn
            .prepare("SELECT username, role, hostname, started_at, last_seen_epoch FROM active_sessions WHERE last_seen_epoch >= ?1 ORDER BY last_seen_epoch DESC")
            .map_err(|e| e.to_string())?;
        let cutoff = now - 120;
        let rows = stmt
            .query_map([cutoff], |r| {
                let username: Option<String> = r.get(0)?;
                let role: Option<String> = r.get(1)?;
                let hostname: Option<String> = r.get(2)?;
                let started: Option<String> = r.get(3)?;
                let last_seen: Option<i64> = r.get(4)?;
                let age = last_seen.map(|ls| (now - ls).max(0)).unwrap_or(0);
                Ok(ActiveUserRow {
                    username: username.unwrap_or_default().into(),
                    role: role.unwrap_or_else(|| "user".into()).into(),
                    hostname: hostname.unwrap_or_else(|| "-".into()).into(),
                    started: started.unwrap_or_default().into(),
                    age: age.to_string().into(),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // open-active-users
    let ui_weak_open_au = ui.as_weak();
    ui.on_open_active_users(move || {
        let Some(ui) = ui_weak_open_au.upgrade() else { return; };
        match load_active_users() {
            Ok(mut vec) => {
                if ui.get_active_users_sort_col() >= 0 {
                    sort_active_user_rows(&mut vec, ui.get_active_users_sort_col(), ui.get_active_users_sort_desc());
                }
                let model = slint::ModelRc::new(slint::VecModel::from(vec));
                ui.set_active_users_rows(model);
                ui.set_active_users_editing(true);
                ui.set_status("Aktif kullanıcılar yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // close-active-users
    let ui_weak_close_au = ui.as_weak();
    ui.on_close_active_users(move || {
        let Some(ui) = ui_weak_close_au.upgrade() else { return; };
        ui.set_active_users_editing(false);
    });

    // logout
    let ui_weak_logout = ui.as_weak();
    ui.on_logout(move || {
        let Some(ui) = ui_weak_logout.upgrade() else { return; };
        presence_stop();
        clear_login_settings();
        ui.set_logged_in(false);
        ui.set_username("".into());
        ui.set_password("".into());
        ui.set_login_error("".into());
        ui.set_current_user("".into());
        ui.set_current_role("".into());
        ui.set_can_manage_users(false);
        ui.set_can_delete(false);
        ui.set_can_view_logs(false);
        ui.set_remember_me(false);
        ui.set_auto_login(false);
        ui.set_status("Oturum kapatıldı".into());
    });

    fn load_detail_rows(ikn: &str, firma: &str) -> Result<Vec<TenderRow>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT rowid, \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\", \"Parti No\", \"Parti Son Teslim Tarihi\", \"Parti Miktari\", \"Parti Tutari\", \"Teslim Ambari\", \"Fatura Kesildi\", \"Odeme Emri Hazirlandi\", \"Ambar teslimi gerceklesti\", \"Heyet Baskanina Haber Verildi\", \"Testler basladi\", \"Test sonuclari geldi\", \"Muayene - Kabul  Evragi imzada\", \"Kabul Yapildi\", \"Sozlesme Tarihi\", \"Aciklama\", \"SonGuncelleme\", \"Parti Teslim Suresi\", \"Testler Basladi Detay\", \"Test Sonuclari Geldi Detay\" FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2 ORDER BY CAST(\"Parti No\" AS INTEGER) ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(rusqlite::params![ikn, firma], |r| {
                let fatura = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(9)?.unwrap_or(rusqlite::types::Value::Null))));
                let odeme = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(10)?.unwrap_or(rusqlite::types::Value::Null))));
                let s_kabul = bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(16)?.unwrap_or(rusqlite::types::Value::Null))));
                let teslim_raw = r.get::<_, Option<String>>(5)?.unwrap_or_default();
                let durum = if odeme { "Ödendi" } else if fatura { "Faturalandı" } else { "Bekliyor" };
                Ok(TenderRow {
                    rowid: r.get::<_, i64>(0)? as i32,
                    selected: false,
                    ikn: r.get::<_, Option<String>>(1)?.unwrap_or_default().into(),
                    firma: r.get::<_, Option<String>>(2)?.unwrap_or_default().into(),
                    ihale: r.get::<_, Option<String>>(3)?.unwrap_or_default().into(),
                    parti_no: r.get::<_, Option<String>>(4)?.unwrap_or_default().into(),
                    teslim: fmt_date(&teslim_raw).into(),
                    miktar: fmt_money(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(6)?.unwrap_or(rusqlite::types::Value::Null))).into(),
                    tutar: fmt_money(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(7)?.unwrap_or(rusqlite::types::Value::Null))).into(),
                    durum: durum.into(),
                    ambar: r.get::<_, Option<String>>(8)?.unwrap_or_default().into(),
                    s_ambar: bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(11)?.unwrap_or(rusqlite::types::Value::Null)))),
                    s_heyet: bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(12)?.unwrap_or(rusqlite::types::Value::Null)))),
                    s_test_basladi: bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(13)?.unwrap_or(rusqlite::types::Value::Null)))),
                    s_test_sonucu: bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(14)?.unwrap_or(rusqlite::types::Value::Null)))),
                    s_kabul_imza: bval(Some(value_to_f64(r.get::<_, Option<rusqlite::types::Value>>(15)?.unwrap_or(rusqlite::types::Value::Null)))),
                    s_kabul,
                    s_fatura: fatura,
                    s_odeme: odeme,
                    sozlesme_tarihi: fmt_date(&r.get::<_, Option<String>>(17)?.unwrap_or_default()).into(),
                    aciklama: r.get::<_, Option<String>>(18)?.unwrap_or_default().into(),
                    son_guncelleme: r.get::<_, Option<String>>(19)?.unwrap_or_default().into(),
                    teslim_suresi: r.get::<_, Option<String>>(20)?.unwrap_or_default().into(),
                    tarih_durum: tarih_durum(&teslim_raw, odeme).into(),
                    test_lab: r.get::<_, Option<String>>(21).ok().flatten().unwrap_or_default().into(),
                    test_sonuc_lab: r.get::<_, Option<String>>(22).ok().flatten().unwrap_or_default().into(),
                    ihale_tarihi: "".into(),
                    ise_baslama: "".into(),
                    ihale_tarihi_tr: "".into(),
                    ise_baslama_tr: "".into(),
                    malzeme: "".into(),
                    ihale_turu: "-".into(),
                    ihale_usulu: "-".into(),
                    yak_maliyet: "0,00 TL".into(),
                    cari_no: "".into(),
                    proje_no: "".into(),
                    kart_no: "".into(),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // open-detail
    let ui_weak_open_detail = ui.as_weak();
    ui.on_open_detail(move |ikn, firma| {
        let Some(ui) = ui_weak_open_detail.upgrade() else { return; };
        let ikn = ikn.to_string();
        let firma = firma.to_string();
        ui.set_detail_title(format!("{} — {}", ikn, firma).into());
        match load_detail_rows(&ikn, &firma) {
            Ok(mut vec) => {
                if ui.get_detail_sort_col() >= 0 {
                    sort_detail_rows(&mut vec, ui.get_detail_sort_col(), ui.get_detail_sort_desc());
                }
                let model = slint::ModelRc::new(slint::VecModel::from(vec));
                ui.set_detail_rows(model);
                ui.set_detail_editing(true);
                ui.set_status("Detay yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // close-detail
    let ui_weak_close_detail = ui.as_weak();
    ui.on_close_detail(move || {
        let Some(ui) = ui_weak_close_detail.upgrade() else { return; };
        ui.set_detail_editing(false);
    });

    fn login_settings_path() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("IHALE_LOGIN_SETTINGS_PATH") {
            return std::path::PathBuf::from(p);
        }
        let base = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        base.join("login_settings.json")
    }

    struct LoginSettings {
        auto_login: bool,
        remember: bool,
        username: String,
        password_hash: String,
    }

    fn load_login_settings() -> Option<LoginSettings> {
        let path = login_settings_path();
        let data = std::fs::read_to_string(&path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&data).ok()?;
        Some(LoginSettings {
            auto_login: v.get("auto_login").and_then(|x| x.as_bool()).unwrap_or(false),
            remember: v.get("remember").and_then(|x| x.as_bool()).unwrap_or(false),
            username: v.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            password_hash: v.get("password_hash").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        })
    }

    fn save_login_settings(username: &str, password_hash: &str, remember: bool, auto_login: bool) {
        let path = login_settings_path();
        let v = serde_json::json!({
            "auto_login": auto_login,
            "remember": remember,
            "username": username,
            "password_hash": password_hash,
        });
        if let Ok(s) = serde_json::to_string_pretty(&v) {
            let _ = std::fs::write(&path, s);
        }
    }

    fn clear_login_settings() {
        let path = login_settings_path();
        let _ = std::fs::remove_file(&path);
    }

    // Kayıtlı giriş bilgilerini yükle ve otomatik giriş açıksa şifre sormadan gir.
    if let Some(ls) = load_login_settings() {
        if !ls.username.is_empty() {
            ui.set_username(ls.username.clone().into());
        }
        ui.set_remember_me(ls.remember);
        ui.set_auto_login(ls.auto_login);
        if ls.auto_login && !ls.username.is_empty() && !ls.password_hash.is_empty() {
            let u = ls.username.clone();
            let db_path = resolve_db_path();
            if let Ok(conn) = rusqlite::Connection::open(&db_path) {
                if let Ok(db_hash) = conn.query_row("SELECT password FROM users WHERE username=?1", [&u], |r| r.get::<_, String>(0)) {
                    // Diskte düz şifre yok; yalnızca DB'deki PBKDF2 özeti eşleşirse otomatik gir.
                    if db_hash == ls.password_hash {
                        let role: String = conn.query_row("SELECT role FROM users WHERE username=?1", [&u], |r| r.get(0)).unwrap_or_else(|_| "user".into());
                        apply_user_context(&ui, &u, &role);
                        load_ui_settings_for_user(&ui, &u);
                        let active: i64 = conn.query_row("SELECT COUNT(*) FROM active_sessions", [], |r| r.get(0)).unwrap_or(0);
                        ui.set_active_count(active.to_string().into());
                        ui.set_active_tab(0);
                        ui.set_logged_in(true);
                        ui.set_status("Otomatik giriş".into());
                        ui.invoke_load_data();
                    }
                }
            }
        }
    }

    // save-ui-settings
    let ui_weak_save_ui = ui.as_weak();
    ui.on_save_ui_settings(move || {
        let Some(ui) = ui_weak_save_ui.upgrade() else { return; };
        save_ui_settings_for_user(&ui);
    });

    // apply-theme
    let ui_weak_theme = ui.as_weak();
    ui.on_apply_theme(move |name| {
        let name = normalize_theme_name(&name).to_string();
        let Some(ui) = ui_weak_theme.upgrade() else { return; };
        if is_builtin_theme(&name) {
            apply_theme_preset(&ui, &name);
        } else if !apply_custom_theme_from_db(&ui, &name) {
            ui.set_status(format!("Tema bulunamadı: {}", name).into());
            return;
        }
        ui.set_ui_theme_name(theme_display_name(&name).into());
        ui.set_theme_save_name(name.clone().into());
        ui.set_ui_theme_is_builtin(is_builtin_theme(&name));
        save_ui_settings_for_user(&ui);
        let user = ui.get_current_user().to_string();
        log_action(&user, "THEME_CHANGED", &format!("Tema: {} (kullanıcı: {})", name, user));
        ui.set_status(format!("Tema uygulandı: {}", name).into());
    });

    // save-theme
    let ui_weak_save_theme = ui.as_weak();
    ui.on_save_theme(move |name| {
        let Some(ui) = ui_weak_save_theme.upgrade() else { return; };
        let name = normalize_theme_name(&name).to_string();
        match save_named_theme(&ui, &name) {
            Ok(()) => {
                refresh_theme_options(&ui);
                ui.set_ui_theme_name(theme_display_name(&name).into());
                ui.set_theme_save_name(name.clone().into());
                ui.set_ui_theme_is_builtin(false);
                save_ui_settings_for_user(&ui);
                let user = ui.get_current_user().to_string();
                log_action(&user, "THEME_SAVED", &format!("Tema kaydedildi: {} (kullanıcı: {})", name, user));
                ui.set_status(format!("Tema kaydedildi: {}", name).into());
            }
            Err(e) => {
                let msg = format!("{}", e);
                ui.set_status(format!("HATA: {}", msg).into());
                ui.set_bulk_alert_reload(false);
                ui.set_bulk_alert_title("Tema Kaydetme Hatası".into());
                ui.set_bulk_alert_message(msg.into());
                ui.set_bulk_alert_open(true);
            }
        }
    });

    // delete-theme
    let ui_weak_del_theme = ui.as_weak();
    ui.on_delete_theme(move |name| {
        let Some(ui) = ui_weak_del_theme.upgrade() else { return; };
        let name = normalize_theme_name(&name).to_string();
        match delete_named_theme(&ui, &name) {
            Ok(()) => {
                refresh_theme_options(&ui);
                let current = normalize_theme_name(&ui.get_ui_theme_name().to_string()).to_string();
                if current == name {
                    apply_theme_preset(&ui, "Açık Klasik");
                    ui.set_ui_theme_is_builtin(true);
                    ui.set_ui_theme_name(theme_display_name("Açık Klasik").into());
                    ui.set_theme_save_name("Açık Klasik".into());
                    save_ui_settings_for_user(&ui);
                }
                let user = ui.get_current_user().to_string();
                log_action(&user, "THEME_DELETED", &format!("Tema silindi: {} (kullanıcı: {})", name, user));
                ui.set_status(format!("Tema silindi: {}", name).into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // open-bulk-edit
    let ui_weak_open_bulk = ui.as_weak();
    let tum_sel_bulk = tum_sel.clone();
    let bulk_records_open = bulk_records.clone();
    ui.on_open_bulk_edit(move || {
        let Some(ui) = ui_weak_open_bulk.upgrade() else { return; };
        // Tüm sekmesinde çoklu seçim varsa yalnız seçili satırları düzenle.
        if ui.get_active_tab() == 1 {
            let ids = {
                let sel = tum_sel_bulk.borrow();
                ordered_tum_selected(&ui, &sel)
            };
            if !ids.is_empty() {
                let ids64: Vec<i64> = ids.iter().map(|v| *v as i64).collect();
                open_bulk_edit_with_rowids(&ui, &ids64, &bulk_records_open);
                return;
            }
        }
        // Seçili ihale varsa (Sözleşme sekmesi veya bağlam menüsü) partilerini hazır doldur.
        let prefill = if !ui.get_selected_ikn().is_empty() && !ui.get_selected_firma().is_empty() {
            rowids_for_tender(ui.get_selected_ikn().as_str(), ui.get_selected_firma().as_str())
        } else {
            Vec::new()
        };
        if prefill.is_empty() {
            ui.set_status("Düzenlenecek kayıt bulunamadı".into());
            return;
        }
        open_bulk_edit_with_rowids(&ui, &prefill, &bulk_records_open);
        if !ui.get_selected_ikn().is_empty() {
            ui.set_status(format!("Toplu düzenleme: {} / {} için kayıtlar hazırlandı", ui.get_selected_ikn(), ui.get_selected_firma()).into());
        }
    });

    // save-bulk-edit: önce zorunlu alan/boş değer kontrolleri, sonra onay overlay'i.
    let ui_weak_save_bulk = ui.as_weak();
    let bulk_records_save = bulk_records.clone();
    ui.on_save_bulk_edit(move || {
        let Some(ui) = ui_weak_save_bulk.upgrade() else { return; };
        let required_checks: [(bool, String, &str); 5] = [
            (ui.get_bulk_do_ikn(), ui.get_bulk_ikn().to_string(), "IKN"),
            (ui.get_bulk_do_firma(), ui.get_bulk_firma().to_string(), "Firma"),
            (ui.get_bulk_do_miktar(), ui.get_bulk_miktar().to_string(), "Parti Miktarı"),
            (ui.get_bulk_do_tutar(), ui.get_bulk_tutar().to_string(), "Parti Tutarı"),
            (ui.get_bulk_do_yak(), ui.get_bulk_yak().to_string(), "Yaklaşık Maliyet"),
        ];
        for (checked, text, label) in required_checks {
            if checked && text.trim().is_empty() {
                let msg = format!(
                    "'{}' için işaretli ama kutu boş.\nDevam etmek için bir değer girin veya işareti kaldırın.",
                    label
                );
                show_bulk_alert(&ui, "Eksik Değer", &msg, false);
                return;
            }
        }
        let n = bulk_records_save.borrow().len();
        if n == 0 {
            show_bulk_alert(&ui, "Hata", "Toplu güncelleme sırasında hata oluştu:\nDüzenlenecek kayıt bulunamadı.", false);
            return;
        }
        ui.set_bulk_confirm_message(
            format!("Seçili {} kaydı güncellemek istediğinize emin misiniz?", n).into(),
        );
        ui.set_bulk_confirm_open(true);
    });

    // confirm-bulk-edit: onaylandıktan sonra Python save_changes akışı.
    let ui_weak_confirm_bulk = ui.as_weak();
    let bulk_records_confirm = bulk_records.clone();
    ui.on_confirm_bulk_edit(move || {
        let Some(ui) = ui_weak_confirm_bulk.upgrade() else { return; };
        ui.set_bulk_confirm_open(false);
        let records = bulk_records_confirm.borrow().clone();
        perform_bulk_save(&ui, &records);
    });

    // cancel-bulk-confirm (Hayır / ESC)
    let ui_weak_cancel_bulk_confirm = ui.as_weak();
    ui.on_cancel_bulk_confirm(move || {
        let Some(ui) = ui_weak_cancel_bulk_confirm.upgrade() else { return; };
        ui.set_bulk_confirm_open(false);
    });

    // close-bulk-alert (Tamam / ESC). Başarılı kayıtta pencereyi kapatıp veriyi yeniler.
    let ui_weak_close_bulk_alert = ui.as_weak();
    let bulk_records_alert = bulk_records.clone();
    ui.on_close_bulk_alert(move || {
        let Some(ui) = ui_weak_close_bulk_alert.upgrade() else { return; };
        let reload = ui.get_bulk_alert_reload();
        ui.set_bulk_alert_open(false);
        ui.set_bulk_alert_reload(false);
        if reload {
            let n = bulk_records_alert.borrow().len();
            ui.set_bulk_editing(false);
            ui.invoke_load_data();
            ui.set_status(format!("Seçili {} kayıt başarıyla güncellendi.", n).into());
        }
    });

    // cancel-bulk-edit
    let ui_weak_cancel_bulk = ui.as_weak();
    ui.on_cancel_bulk_edit(move || {
        let Some(ui) = ui_weak_cancel_bulk.upgrade() else { return; };
        ui.set_bulk_confirm_open(false);
        ui.set_bulk_alert_open(false);
        ui.set_bulk_editing(false);
    });

    fn compute_date_shift_preview(ui: &MainWindow) {
        let days: i64 = ui.get_date_shift_days().to_string().trim().parse().unwrap_or(0);
        let rowids_str = ui.get_date_shift_rowids().to_string();
        let targets: Vec<i64> = rowids_str.split(',').filter_map(|s| s.trim().parse::<i64>().ok()).collect();
        let mut rows: Vec<DateShiftPreviewRow> = Vec::new();
        if targets.is_empty() {
            ui.set_date_shift_preview(slint::ModelRc::new(slint::VecModel::from(rows)));
            return;
        }
        let db_path = resolve_db_path();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            for rid in &targets {
                let row = conn.query_row(
                    r#"SELECT "Ihale Adi", "Parti No", "Parti Son Teslim Tarihi" FROM data WHERE rowid=?1"#,
                    [rid],
                    |r| {
                        Ok((
                            value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                            value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                        ))
                    },
                ).ok();
                if let Some((ihale, parti, current)) = row {
                    let cur = current.trim().to_string();
                    let head = cur.get(..10).unwrap_or(cur.as_str()).to_string();
                    let yeni = if head.is_empty() || days == 0 {
                        String::new()
                    } else {
                        match chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d") {
                            Ok(d) => (d + chrono::Duration::days(days)).format("%d.%m.%Y").to_string(),
                            Err(_) => String::new(),
                        }
                    };
                    let eski = if head.is_empty() { String::new() } else {
                        chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d").map(|d| d.format("%d.%m.%Y").to_string()).unwrap_or(head.clone())
                    };
                    let label = if parti.trim().is_empty() { ihale } else { format!("{} / Parti {}", ihale, parti) };
                    rows.push(DateShiftPreviewRow { ihale_parti: label.into(), eski_tarih: eski.into(), yeni_tarih: yeni.into() });
                }
            }
        }
        ui.set_date_shift_preview(slint::ModelRc::new(slint::VecModel::from(rows)));
    }

    // open-date-shift
    let ui_weak_open_ds = ui.as_weak();
    let tum_sel_shift = tum_sel.clone();
    ui.on_open_date_shift(move || {
        let Some(ui) = ui_weak_open_ds.upgrade() else { return; };
        // Tüm sekmesinde çoklu seçim varsa yalnız seçili satırları ötele.
        if ui.get_active_tab() == 1 {
            let ids = {
                let sel = tum_sel_shift.borrow();
                ordered_tum_selected(&ui, &sel)
            };
            if !ids.is_empty() {
                let joined = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                ui.set_date_shift_rowids(joined.into());
                ui.set_date_shift_days("".into());
                ui.set_date_shift_editing(true);
                compute_date_shift_preview(&ui);
                ui.set_status(format!("Tarih kaydırma: {} seçili kayıt hazırlandı", ids.len()).into());
                return;
            }
        }
        // Seçili ihale varsa (Sözleşme sekmesi veya bağlam menüsü) partilerini hazır doldur.
        let prefill = if !ui.get_selected_ikn().is_empty() && !ui.get_selected_firma().is_empty() {
            rowids_for_tender(ui.get_selected_ikn().as_str(), ui.get_selected_firma().as_str())
        } else {
            Vec::new()
        };
        let joined = prefill.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
        ui.set_date_shift_rowids(joined.into());
        ui.set_date_shift_days("".into());
        ui.set_date_shift_editing(true);
        compute_date_shift_preview(&ui);
        if !ui.get_selected_ikn().is_empty() {
            ui.set_status(format!("Tarih kaydırma: {} / {} için kayıtlar hazırlandı", ui.get_selected_ikn(), ui.get_selected_firma()).into());
        }
    });

    // preview-date-shift
    let ui_weak_preview_ds = ui.as_weak();
    ui.on_preview_date_shift(move || {
        let Some(ui) = ui_weak_preview_ds.upgrade() else { return; };
        compute_date_shift_preview(&ui);
    });

    fn shift_date_str(raw: &str, days: i64) -> Option<String> {
        let head = raw.trim().get(..10).unwrap_or(raw.trim());
        if head.is_empty() || days == 0 { return None; }
        chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d")
            .ok()
            .map(|d| (d + chrono::Duration::days(days)).format("%Y-%m-%d").to_string())
    }
    fn fmt_date_tr(raw: &str) -> String {
        let head = raw.trim().get(..10).unwrap_or(raw.trim());
        chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d")
            .map(|d| d.format("%d.%m.%Y").to_string())
            .unwrap_or_else(|_| head.to_string())
    }

    let ui_weak_open_bulk_shift = ui.as_weak();
    ui.on_open_bulk_date_shift(move || {
        let Some(ui) = ui_weak_open_bulk_shift.upgrade() else { return; };
        // collect selected tender rows (if any) else use ctx row
        let mut pairs: Vec<(String,String)> = Vec::new();
        let model = ui.get_tender_rows();
        for i in 0..model.row_count() {
            if let Some(r) = model.row_data(i) {
                if r.selected {
                    pairs.push((r.ikn.to_string(), r.firma.to_string()));
                }
            }
        }
        if pairs.is_empty() {
            let ikn = ui.get_ctx_ikn().to_string();
            let firma = ui.get_ctx_firma().to_string();
            if ikn.trim().is_empty() { ui.set_status("Sözleşme seçin".into()); return; }
            pairs.push((ikn, firma));
        }
        // unique
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        pairs.retain(|(i,f)| seen.insert(format!("{}||{}", i, f)));

        let db_path = resolve_db_path();
        let mut rowids: Vec<i64> = Vec::new();
        if let Ok(conn) = rusqlite::Connection::open(&db_path) {
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            for (ikn, firma) in &pairs {
                if let Ok(mut stmt) = conn.prepare(r#"SELECT rowid FROM data WHERE "IKN"=?1 AND "Yuklenici Firma"=?2"#) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![ikn, firma], |r| r.get::<_, i64>(0)) {
                        for rr in rows.flatten() { rowids.push(rr); }
                    }
                }
            }
        }
        if rowids.is_empty() { ui.set_status("Kaydırılacak kayıt bulunamadı".into()); return; }
        ui.set_bulk_shift_rowids(rowids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",").into());
        ui.set_bulk_shift_days("0".into());
        ui.set_bulk_shift_all(true);
        ui.set_bulk_shift_ihale(true);
        ui.set_bulk_shift_sozlesme(true);
        ui.set_bulk_shift_ise_baslama(true);
        ui.set_bulk_shift_parti_teslim(true);
        ui.set_bulk_shift_preview(slint::ModelRc::new(slint::VecModel::from(Vec::<DateShiftPreviewRow>::new())));
        ui.set_bulk_shift_open(true);
        ui.invoke_preview_bulk_date_shift();
    });

    let ui_weak_cancel_bulk_shift = ui.as_weak();
    ui.on_cancel_bulk_date_shift(move || {
        let Some(ui) = ui_weak_cancel_bulk_shift.upgrade() else { return; };
        ui.set_bulk_shift_open(false);
    });

    let ui_weak_prev_bulk = ui.as_weak();
    ui.on_preview_bulk_date_shift(move || {
        let Some(ui) = ui_weak_prev_bulk.upgrade() else { return; };
        let days: i64 = ui.get_bulk_shift_days().to_string().trim().parse().unwrap_or(0);
        let rowids: Vec<i64> = ui.get_bulk_shift_rowids().to_string().split(',').filter_map(|s| s.trim().parse().ok()).collect();
        let mut out: Vec<DateShiftPreviewRow> = Vec::new();
        if rowids.is_empty() || days == 0 { ui.set_bulk_shift_preview(slint::ModelRc::new(slint::VecModel::from(out))); return; }
        let db_path = resolve_db_path();
        let Ok(conn) = rusqlite::Connection::open(&db_path) else { ui.set_bulk_shift_preview(slint::ModelRc::new(slint::VecModel::from(out))); return; };
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        // unique contracts by IKN+Firma
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for rid in &rowids {
            let row = conn.query_row(
                r#"SELECT "IKN", "Yuklenici Firma", "Ihale Tarihi", "Sozlesme Tarihi", "Ise Baslama Tarihi" FROM data WHERE rowid=?1"#,
                [rid],
                |r| Ok((value_to_string(r.get::<_, rusqlite::types::Value>(0)?), value_to_string(r.get::<_, rusqlite::types::Value>(1)?), value_to_string(r.get::<_, rusqlite::types::Value>(2)?), value_to_string(r.get::<_, rusqlite::types::Value>(3)?), value_to_string(r.get::<_, rusqlite::types::Value>(4)?))),
            ).ok();
            let Some((ikn, firma, ihale_t, soz_t, ise_t)) = row else { continue; };
            let key = format!("{}||{}", ikn, firma);
            if !seen.insert(key.clone()) { continue; }
            let label_base = if firma.trim().is_empty() { ikn.clone() } else { format!("{} / {}", ikn, firma) };
            if ui.get_bulk_shift_ihale() {
                if let Some(newd) = shift_date_str(&ihale_t, days) {
                    out.push(DateShiftPreviewRow { ihale_parti: format!("[İhale Tarihi] {}", label_base).into(), eski_tarih: fmt_date_tr(&ihale_t).into(), yeni_tarih: fmt_date_tr(&newd).into() });
                }
            }
            if ui.get_bulk_shift_sozlesme() {
                if let Some(newd) = shift_date_str(&soz_t, days) {
                    out.push(DateShiftPreviewRow { ihale_parti: format!("[Sözleşme Tarihi] {}", label_base).into(), eski_tarih: fmt_date_tr(&soz_t).into(), yeni_tarih: fmt_date_tr(&newd).into() });
                }
            }
            if ui.get_bulk_shift_ise_baslama() {
                if let Some(newd) = shift_date_str(&ise_t, days) {
                    out.push(DateShiftPreviewRow { ihale_parti: format!("[İşe Başlama] {}", label_base).into(), eski_tarih: fmt_date_tr(&ise_t).into(), yeni_tarih: fmt_date_tr(&newd).into() });
                }
            }
        }
        ui.set_bulk_shift_preview(slint::ModelRc::new(slint::VecModel::from(out)));
    });

    let ui_weak_adj_bulk = ui.as_weak();
    ui.on_adjust_bulk_shift_days(move |delta| {
        let Some(ui) = ui_weak_adj_bulk.upgrade() else { return; };
        let cur: i64 = ui.get_bulk_shift_days().to_string().trim().parse().unwrap_or(0);
        ui.set_bulk_shift_days((cur + delta as i64).to_string().into());
        let _ = ui.invoke_preview_bulk_date_shift();
    });

    let ui_weak_save_bulk_shift = ui.as_weak();
    ui.on_save_bulk_date_shift(move || {
        let Some(ui) = ui_weak_save_bulk_shift.upgrade() else { return; };
        let days: i64 = ui.get_bulk_shift_days().to_string().trim().parse().unwrap_or(0);
        if days == 0 { ui.set_status("Kaydırılacak gün sayısı 0 olamaz".into()); return; }
        let rowids: Vec<i64> = ui.get_bulk_shift_rowids().to_string().split(',').filter_map(|s| s.trim().parse().ok()).collect();
        if rowids.is_empty() { ui.set_status("Seçili kayıt yok".into()); return; }
        let do_ihale = ui.get_bulk_shift_ihale();
        let do_soz = ui.get_bulk_shift_sozlesme();
        let do_ise = ui.get_bulk_shift_ise_baslama();
        let do_parti = ui.get_bulk_shift_parti_teslim();
        if !(do_ihale || do_soz || do_ise || do_parti) { ui.set_status("Kaydırılacak tarih alanı seçin".into()); return; }
        let db_path = resolve_db_path();
        let user = ui.get_current_user().to_string();
        let audit = format!("Toplu Tarih Kaydırma ({} gün): {} ({})", days, user, chrono::Local::now().format("%d.%m.%Y %H:%M"));
        let result = (|| -> Result<usize, String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let mut n = 0usize;
            // unique contracts for contract-level fields
            let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for rid in &rowids {
                let row = conn.query_row(
                    r#"SELECT "IKN", "Yuklenici Firma", "Ihale Tarihi", "Sozlesme Tarihi", "Ise Baslama Tarihi", "Parti Son Teslim Tarihi" FROM data WHERE rowid=?1"#,
                    [rid],
                    |r| Ok((value_to_string(r.get::<_, rusqlite::types::Value>(0)?), value_to_string(r.get::<_, rusqlite::types::Value>(1)?), value_to_string(r.get::<_, rusqlite::types::Value>(2)?), value_to_string(r.get::<_, rusqlite::types::Value>(3)?), value_to_string(r.get::<_, rusqlite::types::Value>(4)?), value_to_string(r.get::<_, rusqlite::types::Value>(5)?))),
                ).ok();
                let Some((ikn, firma, ihale_t, soz_t, ise_t, teslim_t)) = row else { continue; };
                let key = format!("{}||{}", ikn, firma);
                if seen.insert(key.clone()) {
                    let new_ihale = if do_ihale { shift_date_str(&ihale_t, days) } else { None };
                    let new_soz = if do_soz { shift_date_str(&soz_t, days) } else { None };
                    let new_ise = if do_ise { shift_date_str(&ise_t, days) } else { None };
                    if new_ihale.is_some() || new_soz.is_some() || new_ise.is_some() {
                        // Sözleşme alanları tüm sözleşme satırlarında tutarlı kalsın; SonGuncelleme sadece seçili partilere yazılsın.
                        conn.execute(
                            r#"UPDATE data SET "Ihale Tarihi"=COALESCE(?1,"Ihale Tarihi"), "Sozlesme Tarihi"=COALESCE(?2,"Sozlesme Tarihi"), "Ise Baslama Tarihi"=COALESCE(?3,"Ise Baslama Tarihi") WHERE "IKN"=?4 AND "Yuklenici Firma"=?5"#,
                            rusqlite::params![new_ihale, new_soz, new_ise, ikn, firma],
                        ).map_err(|e| e.to_string())?;
                    }
                }
                let mut row_touched = false;
                if do_parti {
                    if let Some(new_teslim) = shift_date_str(&teslim_t, days) {
                        // recalc delivery duration using (possibly shifted) ise baslama
                        let ise_effective = if do_ise { shift_date_str(&ise_t, days).unwrap_or_else(|| ise_t.clone()) } else { ise_t.clone() };
                        let new_date_opt = parse_date_opt("", &new_teslim).ok().flatten();
                        let ise_opt = parse_date_opt("", &ise_effective).ok().flatten();
                        let yeni_sure = calc_teslim_suresi(ise_opt, new_date_opt);
                        conn.execute(
                            r#"UPDATE data SET "Parti Son Teslim Tarihi"=?1, "Parti Teslim Suresi"=?2, "SonGuncelleme"=?3 WHERE rowid=?4"#,
                            rusqlite::params![new_teslim, yeni_sure, audit, rid],
                        ).map_err(|e| e.to_string())?;
                        n += 1;
                        row_touched = true;
                    }
                } else {
                    // if ise baslama shifted, recalc part delivery durations for this row
                    if do_ise {
                        if let Some(new_ise) = shift_date_str(&ise_t, days) {
                            let new_date_opt = parse_date_opt("", &teslim_t).ok().flatten();
                            let ise_opt = parse_date_opt("", &new_ise).ok().flatten();
                            let yeni_sure = calc_teslim_suresi(ise_opt, new_date_opt);
                            conn.execute(
                                r#"UPDATE data SET "Parti Teslim Suresi"=?1, "SonGuncelleme"=?2 WHERE rowid=?3"#,
                                rusqlite::params![yeni_sure, audit, rid],
                            ).map_err(|e| e.to_string())?;
                            row_touched = true;
                        }
                    }
                }
                // Sözleşme tarihi alanları değiştiyse ama parti satırı yukarıda güncellenmediyse,
                // SonGuncelleme sadece bu seçili partiye yazılsın (diğer partilere değil).
                if !row_touched && (do_ihale || do_soz || do_ise) {
                    conn.execute(r#"UPDATE data SET "SonGuncelleme"=?1 WHERE rowid=?2"#, rusqlite::params![audit, rid]).map_err(|e| e.to_string())?;
                }
            }
            Ok(n)
        })();
        match result {
            Ok(n) => {
                ui.set_status(format!("Tarih kaydırma uygulandı (parti güncellenen: {}, {} gün)", n, days).into());
                ui.set_bulk_shift_open(false);
                ui.invoke_load_data();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // adjust-date-shift-days
    let ui_weak_adj_ds = ui.as_weak();
    ui.on_adjust_date_shift_days(move |delta| {
        let Some(ui) = ui_weak_adj_ds.upgrade() else { return; };
        let cur: i64 = ui.get_date_shift_days().to_string().trim().parse().unwrap_or(0);
        let next = cur + (delta as i64);
        ui.set_date_shift_days(next.to_string().into());
        compute_date_shift_preview(&ui);
    });

    // save-date-shift
    let ui_weak_save_ds = ui.as_weak();
    ui.on_save_date_shift(move || {
        let Some(ui) = ui_weak_save_ds.upgrade() else { return; };
        let days: i64 = ui.get_date_shift_days().to_string().trim().parse().unwrap_or(0);
        let rowids_str = ui.get_date_shift_rowids().to_string();
        if rowids_str.trim().is_empty() {
            ui.set_status("Tarih kaydırma için kayıt seçin (Sözleşme satırına sağ tıklayın veya ilgili menüyü kullanın)".into());
            return;
        }
        if days == 0 {
            ui.set_status("Kaydırılacak gün sayısı 0 olamaz".into());
            return;
        }
        let db_path = resolve_db_path();
        let user = ui.get_current_user().to_string();
        let result = (|| -> Result<(usize, usize), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let targets: Vec<i64> = rowids_str
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
            if targets.is_empty() {
                return Err("Geçerli rowid bulunamadı".to_string());
            }
            let audit = format!(
                "Tarih Öteleme ({} gün): {} ({})",
                days,
                user,
                chrono::Local::now().format("%d.%m.%Y %H:%M")
            );
            let mut n = 0usize;
            let mut skipped = 0usize;
            let mut details: Vec<String> = Vec::new();
            for rid in &targets {
                let row = conn
                    .query_row(
                        r#"SELECT "IKN", "Yuklenici Firma", "Parti No", "Parti Son Teslim Tarihi", "Ise Baslama Tarihi" FROM data WHERE rowid=?1"#,
                        [rid],
                        |r| {
                            Ok((
                                value_to_string(r.get::<_, rusqlite::types::Value>(0)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(1)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(2)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(3)?),
                                value_to_string(r.get::<_, rusqlite::types::Value>(4)?),
                            ))
                        },
                    )
                    .ok();
                let Some((ikn, firma, parti, current, ise_baslama)) = row else {
                    skipped += 1;
                    continue;
                };
                let cur = current.trim();
                let head = cur.get(..10).unwrap_or(cur);
                if head.is_empty() {
                    skipped += 1;
                    continue;
                }
                let new_date = match chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d") {
                    Ok(d) => (d + chrono::Duration::days(days)).format("%Y-%m-%d").to_string(),
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                let new_date_opt = parse_date_opt("", &new_date).ok().flatten();
                let ise_opt = parse_date_opt("", &ise_baslama).ok().flatten();
                let yeni_sure = calc_teslim_suresi(ise_opt, new_date_opt);
                conn.execute(
                    r#"UPDATE data SET "Parti Son Teslim Tarihi"=?1, "Parti Teslim Suresi"=?2, "SonGuncelleme"=?3 WHERE rowid=?4"#,
                    rusqlite::params![new_date, yeni_sure, audit, rid],
                )
                .map_err(|e| e.to_string())?;
                details.push(format!("IKN: {}, Firma: {}, Parti: {}", ikn, firma, parti));
                n += 1;
            }
            if !details.is_empty() {
                let mut final_log = format!("Gün: {} | Ötelenen: {} | Atlanan (tarih boş/hatalı): {}", days, n, skipped);
                final_log.push_str(" | Detaylar: ");
                final_log.push_str(&details.join("; "));
                drop(conn);
                log_action(&user, "Toplu Tarih Öteleme", &final_log);
            }
            Ok((n, skipped))
        })();
        match result {
            Ok((n, skipped)) => {
                ui.set_date_shift_editing(false);
                ui.set_date_shift_preview(slint::ModelRc::new(slint::VecModel::from(Vec::<DateShiftPreviewRow>::new())));
                if skipped > 0 {
                    ui.set_status(format!("{} kayıt tarihi kaydırıldı ({} gün), {} atlandı", n, days, skipped).into());
                } else {
                    ui.set_status(format!("{} kayıt tarihi kaydırıldı ({} gün)", n, days).into());
                }
                ui.invoke_load_data();
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // cancel-date-shift
    let ui_weak_cancel_ds = ui.as_weak();
    ui.on_cancel_date_shift(move || {
        let Some(ui) = ui_weak_cancel_ds.upgrade() else { return; };
        ui.set_date_shift_editing(false);
        ui.set_date_shift_preview(slint::ModelRc::new(slint::VecModel::from(Vec::<DateShiftPreviewRow>::new())));
    });

    fn load_firm_detail_rows(firma: &str) -> Result<Vec<FirmDetailRow>, String> {
        let db_path = resolve_db_path();
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        // Python parity: group by IKN + Ihale Adi (tender), get first row's dates and sum of amounts
        let mut stmt = conn
            .prepare(
                "SELECT d1.\"IKN\", d1.\"Ihale Adi\", \
                        COALESCE(SUM(d1.\"Parti Tutari\"),0.0), \
                        MAX(CASE WHEN d1.\"Ihale Tarihi\" IS NOT NULL AND d1.\"Ihale Tarihi\"<>'' THEN substr(d1.\"Ihale Tarihi\",1,10) END), \
                        MAX(CASE WHEN d1.\"Sozlesme Tarihi\" IS NOT NULL AND d1.\"Sozlesme Tarihi\"<>'' THEN substr(d1.\"Sozlesme Tarihi\",1,10) END), \
                        MAX(CASE WHEN d1.\"Ise Baslama Tarihi\" IS NOT NULL AND d1.\"Ise Baslama Tarihi\"<>'' THEN substr(d1.\"Ise Baslama Tarihi\",1,10) END), \
                        MAX(CASE WHEN d1.\"Parti Son Teslim Tarihi\" IS NOT NULL AND d1.\"Parti Son Teslim Tarihi\"<>'' THEN substr(d1.\"Parti Son Teslim Tarihi\",1,10) END) \
                 FROM data d1 \
                 WHERE d1.\"Yuklenici Firma\"=?1 \
                 GROUP BY d1.\"IKN\", d1.\"Ihale Adi\" \
                 ORDER BY d1.\"IKN\"",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([firma], |r| {
                let ihale_tarihi: Option<String> = r.get(3)?;
                let sozlesme_tarihi: Option<String> = r.get(4)?;
                let ise_baslama_tarihi: Option<String> = r.get(5)?;
                let is_sonu_tarihi: Option<String> = r.get(6)?;
                
                // Convert YYYY-MM-DD to DD.MM.YYYY for display (Python parity)
                fn fmt_tr(s: Option<String>) -> String {
                    s.map(|d| {
                        let d = d.trim();
                        if d.len() >= 10 {
                            let parts: Vec<&str> = d[..10].split('-').collect();
                            if parts.len() == 3 {
                                return format!("{}.{}.{}", parts[2], parts[1], parts[0]);
                            }
                        }
                        d.to_string()
                    }).unwrap_or_default()
                }
                
                Ok(FirmDetailRow {
                    ikn: r.get::<_, Option<String>>(0)?.unwrap_or_default().into(),
                    ihale: r.get::<_, Option<String>>(1)?.unwrap_or_default().into(),
                    sozlesme_tutar: fmt_money(r.get::<_, f64>(2)?).into(),
                    ihale_tarihi: fmt_tr(ihale_tarihi).into(),
                    sozlesme_tarihi: fmt_tr(sozlesme_tarihi).into(),
                    ise_baslama_tarihi: fmt_tr(ise_baslama_tarihi).into(),
                    is_sonu_tarihi: fmt_tr(is_sonu_tarihi).into(),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // open-firm-detail
    let ui_weak_open_fd = ui.as_weak();
    ui.on_open_firm_detail(move |firma| {
        let Some(ui) = ui_weak_open_fd.upgrade() else { return; };
        let firma = firma.to_string();
        ui.set_firm_detail_name(firma.clone().into());
        match load_firm_detail_rows(&firma) {
            Ok(mut vec) => {
                if ui.get_firm_detail_sort_col() >= 0 {
                    sort_firm_detail_rows(&mut vec, ui.get_firm_detail_sort_col(), ui.get_firm_detail_sort_desc());
                }
                // Calculate total amount
                let total: f64 = vec.iter().map(|r| parse_money_to_f64(&r.sozlesme_tutar)).sum();
                ui.set_firm_detail_total(firm_detail_total_text(total).into());
                let model = slint::ModelRc::new(slint::VecModel::from(vec));
                ui.set_firm_detail_rows(model);
                ui.set_firm_detail_editing(true);
                ui.set_status("Firma detayı yüklendi".into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // close-firm-detail
    let ui_weak_close_fd = ui.as_weak();
    ui.on_close_firm_detail(move || {
        let Some(ui) = ui_weak_close_fd.upgrade() else { return; };
        ui.set_firm_detail_editing(false);
    });

    // export-firm-detail-excel
    let ui_weak_export_fd = ui.as_weak();
    ui.on_export_firm_detail_excel(move || {
        let Some(ui) = ui_weak_export_fd.upgrade() else { return; };
        let firma = ui.get_firm_detail_name().to_string();
        let rows = ui.get_firm_detail_rows();
        let mut csv = String::new();
        csv.push_str("IKN No,İhale Adı,Sözleşme Tutarı,İhale Tarihi,Sözleşme Tarihi,İşe Başlama Tarihi,İş Sonu Tarihi\n");
        let mut total: f64 = 0.0;
        for r in rows.iter() {
            csv.push_str(&format!("\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"\n",
                r.ikn, r.ihale, r.sozlesme_tutar, r.ihale_tarihi, r.sozlesme_tarihi, r.ise_baslama_tarihi, r.is_sonu_tarihi));
            total += parse_money_to_f64(&r.sozlesme_tutar);
        }
        csv.push_str(&format!("\"Toplam Sözleşme Tutari: {}\"\n", firm_detail_total_text(total)));
        
        // Save to temp file and open with default app
        use std::fs;
        let path = format!("/tmp/{}_ihale_gecmisi.csv", firma.replace("/", "_").replace(" ", "_"));
        if fs::write(&path, csv).is_ok() {
            ui.set_status(format!("CSV dışa aktarıldı: {}", path).into());
            // Try to open with default app
            let _ = std::process::Command::new("xdg-open").arg(&path).spawn();
        } else {
            ui.set_status("CSV yazma hatası".into());
        }
    });

    // format-money-input callback
    ui.on_format_money_input(|text| format_money_live(&text).into());

    /// Takvim aramasına uyan ay kayıtları (IKN/Firma/İhale/Ambar vb. aynı arama alanları).
    fn cal_matching_rows(year: i32, month: i32, query: &str) -> Vec<TenderRow> {
        let ym = format!("{:04}-{:02}", year, month);
        load_rows_where(
            " WHERE substr(\"Parti Son Teslim Tarihi\",1,7)=?1 ORDER BY \"IKN\"",
            &[&ym],
        )
        .unwrap_or_default()
        .into_iter()
        .filter(|r| tender_matches_search_needle(r, query))
        .collect()
    }

    fn cal_compute_days(year: i32, month: i32, query: &str) -> Vec<CalDay> {
        let rows = cal_matching_rows(year, month, query);
        let counts = cal_summarize_rows(&rows, chrono::Local::now().date_naive());
        cal_build_days(&counts, year, month)
    }

    fn load_cal_day_rows(
        year: i32,
        month: i32,
        day: i32,
        query: &str,
    ) -> Result<Vec<TenderRow>, String> {
        if day <= 0 { return Ok(vec![]); }
        let date = format!("{:04}-{:02}-{:02}", year, month, day);
        let rows = load_rows_where(
            " WHERE substr(\"Parti Son Teslim Tarihi\",1,10)=?1 ORDER BY \"IKN\"",
            &[&date],
        )?;
        Ok(rows
            .into_iter()
            .filter(|r| tender_matches_search_needle(r, query))
            .collect())
    }

    fn refresh_calendar_summary(ui: &MainWindow, year: i32, month: i32, query: &str) {
        let month_rows = cal_matching_rows(year, month, query);
        let summary = cal_compute_monthly_summary(&month_rows);
        ui.set_cal_total_miktar(summary.total_count.to_string().into());
        ui.set_cal_total_amount(summary.total_amount.into());
        ui.set_cal_paid_miktar(summary.paid_count.to_string().into());
        ui.set_cal_paid_amount(summary.paid_amount.into());
        ui.set_cal_remaining_miktar(summary.remaining_count.to_string().into());
        ui.set_cal_remaining_amount(summary.remaining_amount.into());
    }

    fn refresh_calendar_view(ui: &MainWindow) {
        let y = ui.get_cal_year();
        let m = ui.get_cal_month();
        let d = ui.get_cal_selected();
        let query = ui.get_cal_search_text().to_string();
        let days = cal_compute_days(y, m, &query);
        ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
        if d > 0 {
            if let Ok(rows) = load_cal_day_rows(y, m, d, &query) {
                ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
            }
        } else {
            ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(Vec::<TenderRow>::new())));
        }
        refresh_calendar_summary(ui, y, m, &query);
    }

    fn init_calendar_at(ui: &MainWindow, date: Option<chrono::NaiveDate>) {
        use chrono::Datelike;
        let chosen = date.unwrap_or_else(|| chrono::Local::now().date_naive());
        let y = chosen.year();
        let m = chosen.month() as i32;
        let d = chosen.day() as i32;
        ui.set_cal_year(y);
        ui.set_cal_month(m);
        ui.set_cal_selected(d);
        ui.set_cal_result(format!("{:04}-{:02}-{:02}", y, m, d).into());
        let query = ui.get_cal_search_text().to_string();
        let days = cal_compute_days(y, m, &query);
        ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
        let rows = load_cal_day_rows(y, m, d, &query).unwrap_or_default();
        ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        refresh_calendar_summary(ui, y, m, &query);
    }

    fn init_calendar(ui: &MainWindow) {
        init_calendar_at(ui, None);
    }

    fn calendar_field_date(raw: &str) -> Option<chrono::NaiveDate> {
        let t = raw.trim();
        if t.is_empty() { return None; }
        let head: String = t.chars().take(10).collect();
        chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d")
            .or_else(|_| chrono::NaiveDate::parse_from_str(&head, "%d.%m.%Y"))
            .ok()
    }

    fn calendar_target_date(ui: &MainWindow, target: &str) -> Option<chrono::NaiveDate> {
        let raw = match target {
            "edit-teslim" => ui.get_edit_teslim().to_string(),
            "new-teslim" => ui.get_new_teslim().to_string(),
            "edit-sozlesme" => ui.get_edit_sozlesme_tarihi().to_string(),
            "new-sozlesme" => ui.get_new_sozlesme_tarihi().to_string(),
            "edit-ihale" => ui.get_edit_ihale_tarihi().to_string(),
            "new-ihale" => ui.get_new_ihale_tarihi().to_string(),
            "edit-ise" => ui.get_edit_ise_baslama().to_string(),
            "new-ise" => ui.get_new_ise_baslama().to_string(),
            "bulk-sozlesme" => ui.get_bulk_sozlesme().to_string(),
            "bulk-ihale-tarihi" => ui.get_bulk_ihale_tarihi().to_string(),
            "bulk-ise-baslama" => ui.get_bulk_ise().to_string(),
            _ => return None,
        };
        calendar_field_date(&raw)
    }

    // open-calendar
    let ui_weak_open_cal = ui.as_weak();
    ui.on_open_calendar(move || {
        let Some(ui) = ui_weak_open_cal.upgrade() else { return; };
        ui.set_cal_target("".into());
        init_calendar(&ui);
        ui.set_calendar_editing(false);
    });

    // open-calendar-for (date picker mode)
    let ui_weak_open_calf = ui.as_weak();
    ui.on_open_calendar_for(move |target| {
        let Some(ui) = ui_weak_open_calf.upgrade() else { return; };
        let initial = calendar_target_date(&ui, target.as_str());
        ui.set_cal_target(target);
        init_calendar_at(&ui, initial);
        ui.set_calendar_editing(true); // overlay
    });

    // close-calendar
    let ui_weak_close_cal = ui.as_weak();
    ui.on_close_calendar(move || {
        let Some(ui) = ui_weak_close_cal.upgrade() else { return; };
        ui.set_calendar_editing(false);
        ui.set_cal_target("".into());
    });

    // cal-prev-month
    let ui_weak_prev = ui.as_weak();
    ui.on_cal_prev_month(move || {
        let Some(ui) = ui_weak_prev.upgrade() else { return; };
        let mut y = ui.get_cal_year();
        let mut m = ui.get_cal_month();
        m -= 1;
        if m < 1 { m = 12; y -= 1; }
        ui.set_cal_year(y);
        ui.set_cal_month(m);
        let query = ui.get_cal_search_text().to_string();
        let days = cal_compute_days(y, m, &query);
        ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
        ui.set_cal_selected(0);
        ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(Vec::<TenderRow>::new())));
        refresh_calendar_summary(&ui, y, m, &query);
    });

    // cal-next-month
    let ui_weak_next = ui.as_weak();
    ui.on_cal_next_month(move || {
        let Some(ui) = ui_weak_next.upgrade() else { return; };
        let mut y = ui.get_cal_year();
        let mut m = ui.get_cal_month();
        m += 1;
        if m > 12 { m = 1; y += 1; }
        ui.set_cal_year(y);
        ui.set_cal_month(m);
        let query = ui.get_cal_search_text().to_string();
        let days = cal_compute_days(y, m, &query);
        ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
        ui.set_cal_selected(0);
        ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(Vec::<TenderRow>::new())));
        refresh_calendar_summary(&ui, y, m, &query);
    });

    // cal-select-day
    let ui_weak_sel = ui.as_weak();
    ui.on_cal_select_day(move |day| {
        let Some(ui) = ui_weak_sel.upgrade() else { return; };
        ui.set_cal_selected(day);
        let y = ui.get_cal_year();
        let m = ui.get_cal_month();
        let val = format!("{:04}-{:02}-{:02}", y, m, day);
        ui.set_cal_result(val.clone().into());
        let query = ui.get_cal_search_text().to_string();
        match load_cal_day_rows(y, m, day, &query) {
            Ok(rows) => ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(rows))),
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
        let target = ui.get_cal_target().to_string();
        match target.as_str() {
            "edit-teslim" => { ui.set_edit_teslim(fmt_date(&val).into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "new-teslim" => { ui.set_new_teslim(val.into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "edit-sozlesme" => {
                let next = date_add_days(&val, 1);
                ui.set_edit_sozlesme_tarihi(fmt_date(&val).into());
                ui.set_edit_ise_baslama(fmt_date(&next).into());
                ui.set_calendar_editing(false);
                ui.set_cal_target("".into());
            }
            "new-sozlesme" => {
                let next = date_add_days(&val, 1);
                ui.set_new_sozlesme_tarihi(val.into());
                ui.set_new_ise_baslama(next.into());
                ui.set_calendar_editing(false);
                ui.set_cal_target("".into());
            }
            "edit-ihale" => { ui.set_edit_ihale_tarihi(fmt_date(&val).into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "new-ihale" => { ui.set_new_ihale_tarihi(val.into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "edit-ise" => { ui.set_edit_ise_baslama(fmt_date(&val).into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "new-ise" => { ui.set_new_ise_baslama(val.into()); ui.set_calendar_editing(false); ui.set_cal_target("".into()); }
            "bulk-sozlesme" => {
                ui.set_bulk_sozlesme(fmt_date(&val).into());
                // Python on_sozlesme_date_changed: yalnız "İşe Başlama Tarihini Güncelle" işaretliyse +1 gün.
                if ui.get_bulk_do_ise() {
                    let next = date_add_days(&val, 1);
                    ui.set_bulk_ise(fmt_date(&next).into());
                }
                ui.set_calendar_editing(false);
                ui.set_cal_target("".into());
            }
            "bulk-ihale-tarihi" => {
                ui.set_bulk_ihale_tarihi(fmt_date(&val).into());
                ui.set_calendar_editing(false);
                ui.set_cal_target("".into());
            }
            "bulk-ise-baslama" => {
                ui.set_bulk_ise(fmt_date(&val).into());
                ui.set_calendar_editing(false);
                ui.set_cal_target("".into());
            }
            _ => {}
        }
    });

    // filter-calendar (Takvim Görünümü arama çubuğu)
    // clear-active-filter: aktif sekmenin filtresini temizle
    let ui_weak_clear = ui.as_weak();
    ui.on_clear_active_filter(move || {
        let Some(ui) = ui_weak_clear.upgrade() else { return; };
        match ui.get_active_tab() {
            0 => {
                ui.set_guncel_filter_text("".into());
                ui.set_guncel_firm_filter_index(0);
                ui.set_guncel_tender_filter_index(0);
                ui.set_show_all_active(false);
                ui.set_card_filter_limit(0);
                ui.set_tender_filter_active(false);
                ui.set_tender_filter_rowid(0);
                ui.set_stepf_ambar(0);
                ui.set_stepf_heyet(0);
                ui.set_stepf_test_basladi(0);
                ui.set_stepf_test_sonucu(0);
                ui.set_stepf_kabul_imza(0);
                ui.set_stepf_kabul(0);
                ui.set_stepf_fatura(0);
                ui.set_stepf_odeme(0);
                ui.invoke_apply_filter();
            }
            1 => {
                ui.set_tum_filter_text("".into());
                ui.set_tum_firm_filter_index(0);
                ui.set_tum_tender_filter_index(0);
                ui.set_list_date_filter(false);
                ui.set_list_date_field(0);
                ui.invoke_apply_filter();
            }
            2 => {
                ui.set_cal_search_text("".into());
                ui.invoke_filter_calendar();
            }
            3 => {
                ui.set_tender_filter("".into());
                ui.invoke_load_tenders();
            }
            4 => {
                ui.set_firm_search_text("".into());
                ui.invoke_filter_firms();
            }
            5 => {
                ui.set_log_search_text("".into());
                ui.invoke_filter_logs();
            }
            _ => {}
        }
    });

    let ui_weak_filter_cal = ui.as_weak();
    ui.on_filter_calendar(move || {
        let Some(ui) = ui_weak_filter_cal.upgrade() else { return; };
        let y = ui.get_cal_year();
        let m = ui.get_cal_month();
        let d = ui.get_cal_selected();
        let query = ui.get_cal_search_text().to_string();
        let days = cal_compute_days(y, m, &query);
        ui.set_cal_days(slint::ModelRc::new(slint::VecModel::from(days)));
        if d > 0 {
            match load_cal_day_rows(y, m, d, &query) {
                Ok(rows) => ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(rows))),
                Err(e) => ui.set_status(format!("HATA: {}", e).into()),
            }
        } else {
            ui.set_cal_day_rows(slint::ModelRc::new(slint::VecModel::from(Vec::<TenderRow>::new())));
        }
        refresh_calendar_summary(&ui, y, m, &query);
    });

    fn ms_options_for(target: &str, current: &str) -> (String, Vec<MultiSelectOption>) {
        top_ms_options_for(std::path::Path::new(&resolve_db_path()), target, current)
    }

    // open-multiselect
    let ui_weak_open_ms = ui.as_weak();
    ui.on_open_multiselect(move || {
        let Some(ui) = ui_weak_open_ms.upgrade() else { return; };
        let (title, opts) = ms_options_for("", "");
        ui.set_ms_title(title.into());
        ui.set_multiselect_options(slint::ModelRc::new(slint::VecModel::from(opts)));
        ui.set_ms_target("".into());
        ui.set_multiselect_result("".into());
        ui.set_multiselect_editing(true);
    });

    // open-multiselect-for
    let ui_weak_open_msf = ui.as_weak();
    ui.on_open_multiselect_for(move |target| {
        let Some(ui) = ui_weak_open_msf.upgrade() else { return; };
        let current = match target.as_str() {
            "edit-ambar" => ui.get_edit_teslim_ambari().to_string(),
            "new-ambar" => ui.get_new_teslim_ambari().to_string(),
            "edit-test-lab" => ui.get_edit_test_lab().to_string(),
            "edit-test-sonuc-lab" => ui.get_edit_test_sonuc_lab().to_string(),
            "q-test-lab" => ui.get_q_test_lab().to_string(),
            "q-test-sonuc-lab" => ui.get_q_test_sonuc_lab().to_string(),
            "bulk-test-lab" => ui.get_bulk_test_lab().to_string(),
            "bulk-test-sonuc-lab" => ui.get_bulk_test_sonuc_lab().to_string(),
            _ => String::new(),
        };
        let (title, opts) = ms_options_for(target.as_str(), &current);
        ui.set_ms_title(title.into());
        ui.set_multiselect_options(slint::ModelRc::new(slint::VecModel::from(opts)));
        ui.set_ms_target(target);
        ui.set_multiselect_result(current.into());
        ui.set_multiselect_editing(true);
    });

    // toggle-ms-index (ambar: tek seçim / laboratuvar: çoklu seçim)
    let ui_weak_toggle_ms = ui.as_weak();
    ui.on_toggle_ms_index(move |idx| {
        let Some(ui) = ui_weak_toggle_ms.upgrade() else { return; };
        let single = ui.get_ms_target().ends_with("-ambar");
        let mut opts: Vec<MultiSelectOption> = ui.get_multiselect_options().iter().collect();
        let idx = idx as usize;
        if idx >= opts.len() { return; }
        let new_state = !opts[idx].checked;
        if single {
            for o in opts.iter_mut() { o.checked = false; }
        }
        opts[idx].checked = new_state;
        let selected: Vec<String> = opts
            .iter()
            .filter(|o| o.checked)
            .map(|o| o.label.to_string())
            .collect();
        ui.set_multiselect_result(selected.join(", ").into());
        ui.set_multiselect_options(slint::ModelRc::new(slint::VecModel::from(opts)));
    });

    // close-multiselect
    let ui_weak_close_ms = ui.as_weak();
    ui.on_close_multiselect(move || {
        let Some(ui) = ui_weak_close_ms.upgrade() else { return; };
        ui.set_multiselect_editing(false);
    });

    // confirm-multiselect
    let ui_weak_confirm_ms = ui.as_weak();
    ui.on_confirm_multiselect(move || {
        let Some(ui) = ui_weak_confirm_ms.upgrade() else { return; };
        let single = ui.get_ms_target().ends_with("-ambar");
        let mut selected: Vec<String> = ui
            .get_multiselect_options()
            .iter()
            .filter(|o| o.checked)
            .map(|o| o.label.to_string())
            .collect();
        if single { selected.truncate(1); }
        let joined = selected.join(", ");
        ui.set_multiselect_result(joined.clone().into());
        let target = ui.get_ms_target().to_string();
        match target.as_str() {
            "edit-ambar" => ui.set_edit_teslim_ambari(joined.clone().into()),
            "new-ambar" => ui.set_new_teslim_ambari(joined.clone().into()),
            "edit-test-lab" => ui.set_edit_test_lab(joined.clone().into()),
            "edit-test-sonuc-lab" => ui.set_edit_test_sonuc_lab(joined.clone().into()),
            "q-test-lab" => ui.set_q_test_lab(joined.clone().into()),
            "q-test-sonuc-lab" => ui.set_q_test_sonuc_lab(joined.clone().into()),
            "bulk-test-lab" => ui.set_bulk_test_lab(joined.clone().into()),
            "bulk-test-sonuc-lab" => ui.set_bulk_test_sonuc_lab(joined.clone().into()),
            _ => {}
        }
        ui.set_multiselect_editing(false);
        ui.set_ms_target("".into());
        ui.set_status(format!("Seçilen: {}", joined).into());
    });

    // open-step-filter
    let ui_weak_open_sf = ui.as_weak();
    ui.on_open_step_filter(move || {
        let Some(ui) = ui_weak_open_sf.upgrade() else { return; };
        ui.set_sf_state0(ui.get_stepf_ambar());
        ui.set_sf_state1(ui.get_stepf_heyet());
        ui.set_sf_state2(ui.get_stepf_test_basladi());
        ui.set_sf_state3(ui.get_stepf_test_sonucu());
        ui.set_sf_state4(ui.get_stepf_kabul_imza());
        ui.set_sf_state5(ui.get_stepf_kabul());
        ui.set_sf_state6(ui.get_stepf_fatura());
        ui.set_sf_state7(ui.get_stepf_odeme());
        ui.set_step_filter_editing(true);
    });

    // close-step-filter
    let ui_weak_close_sf = ui.as_weak();
    ui.on_close_step_filter(move || {
        let Some(ui) = ui_weak_close_sf.upgrade() else { return; };
        ui.set_step_filter_editing(false);
    });

    // confirm-step-filter
    let ui_weak_confirm_sf = ui.as_weak();
    ui.on_confirm_step_filter(move || {
        let Some(ui) = ui_weak_confirm_sf.upgrade() else { return; };
        ui.set_stepf_ambar(ui.get_sf_state0());
        ui.set_stepf_heyet(ui.get_sf_state1());
        ui.set_stepf_test_basladi(ui.get_sf_state2());
        ui.set_stepf_test_sonucu(ui.get_sf_state3());
        ui.set_stepf_kabul_imza(ui.get_sf_state4());
        ui.set_stepf_kabul(ui.get_sf_state5());
        ui.set_stepf_fatura(ui.get_sf_state6());
        ui.set_stepf_odeme(ui.get_sf_state7());
        ui.set_step_filter_editing(false);
        let active = [ui.get_sf_state0(), ui.get_sf_state1(), ui.get_sf_state2(), ui.get_sf_state3(), ui.get_sf_state4(), ui.get_sf_state5(), ui.get_sf_state6(), ui.get_sf_state7()]
            .iter()
            .filter(|s| **s != 0)
            .count();
        // Adım filtresi de bir filtre seçimidir: önce ilk 2 devam eden kayıt gösterilir,
        // "Tümünü Göster" ile tamamı açılır.
        let any_filter = active > 0
            || !ui.get_guncel_filter_text().is_empty()
            || ui.get_guncel_firm_filter_index() > 0
            || ui.get_guncel_tender_filter_index() > 0
            || ui.get_tender_filter_active();
        ui.set_card_filter_limit(if any_filter { 2 } else { 0 });
        ui.set_status(format!("İşlem adımı filtresi: {} adım", active).into());
        ui.invoke_apply_filter();
    });

    // open-bulk-selected-tenders (Tüm sağ tık: seçili IKN+Firma gruplarını topluca düzenle)
    let ui_weak_bt = ui.as_weak();
    let tum_sel_bt = tum_sel.clone();
    let pick_groups_bt = tender_pick_groups.clone();
    let bulk_records_bt = bulk_records.clone();
    ui.on_open_bulk_selected_tenders(move || {
        let Some(ui) = ui_weak_bt.upgrade() else { return; };
        if ui.get_active_tab() != 1 {
            return;
        }
        let groups = {
            let sel = tum_sel_bt.borrow();
            selected_tender_groups(&ui, &sel)
        };
        if groups.is_empty() {
            ui.set_status("Seçili satırlar için ihale bilgisi bulunamadı".into());
            return;
        }
        if groups.len() == 1 {
            let (ikn, firma, _, _) = &groups[0];
            open_bulk_edit_for_pair(&ui, ikn, firma, &bulk_records_bt);
            return;
        }
        *pick_groups_bt.borrow_mut() = groups
            .iter()
            .map(|g| (g.0.clone(), g.1.clone()))
            .collect();
        let labels: Vec<slint::SharedString> = groups
            .iter()
            .map(|g| format!("{} / {}  ({} parti)", g.0, g.1, g.3).into())
            .collect();
        ui.set_tender_pick_options(slint::ModelRc::new(slint::VecModel::from(labels)));
        ui.set_tender_pick_open(true);
    });

    // pick-tender-group: çoklu grupta seçilen IKN+Firma'nın tüm partilerini düzenle
    let ui_weak_pick = ui.as_weak();
    let pick_groups_pick = tender_pick_groups.clone();
    let bulk_records_pick = bulk_records.clone();
    ui.on_pick_tender_group(move |idx| {
        let Some(ui) = ui_weak_pick.upgrade() else { return; };
        let groups = pick_groups_pick.borrow().clone();
        if let Some((ikn, firma)) = groups.get(idx.max(0) as usize).cloned() {
            ui.set_tender_pick_open(false);
            ui.set_tender_pick_options(slint::ModelRc::new(slint::VecModel::from(
                Vec::<slint::SharedString>::new(),
            )));
            open_bulk_edit_for_pair(&ui, &ikn, &firma, &bulk_records_pick);
        }
    });

    // cancel-tender-pick
    let ui_weak_pick_cancel = ui.as_weak();
    let pick_groups_cancel = tender_pick_groups.clone();
    ui.on_cancel_tender_pick(move || {
        let Some(ui) = ui_weak_pick_cancel.upgrade() else { return; };
        pick_groups_cancel.borrow_mut().clear();
        ui.set_tender_pick_open(false);
        ui.set_tender_pick_options(slint::ModelRc::new(slint::VecModel::from(
            Vec::<slint::SharedString>::new(),
        )));
    });

    // select-all-visible-tenders (Sözleşme Bilgileri sayfasında Ctrl+A)
    let ui_weak_sel_tenders = ui.as_weak();
    ui.on_select_all_visible_tenders(move || {
        let Some(ui) = ui_weak_sel_tenders.upgrade() else { return; };
        if ui.get_active_tab() != 3 { return; }
        let model = ui.get_tender_rows();
        let mut rows: Vec<TenderSummaryRow> = Vec::new();
        for i in 0..model.row_count() {
            if let Some(r) = model.row_data(i) { rows.push(r); }
        }
        let all_selected = !rows.is_empty() && rows.iter().all(|r| r.selected);
        for r in &mut rows { r.selected = !all_selected; }
        let count = rows.iter().filter(|r| r.selected).count();
        ui.set_tender_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
        ui.set_status(format!("{} sözleşme seçildi", count).into());
    });

    // apply-tender-filter (Python kart sağ tık: bu ihaleye filtre uygula)
    let ui_weak_atf = ui.as_weak();
    ui.on_apply_tender_filter(move |rowid| {
        let Some(ui) = ui_weak_atf.upgrade() else { return; };
        let db_path = resolve_db_path();
        let result = (|| -> Result<(String, String, String), String> {
            if rowid <= 0 {
                // Sözleşme satırı bağlam menüsü: rowid yok, seçili sözleşmeyi kullan.
                return Ok((
                    ui.get_selected_ikn().to_string(),
                    ui.get_selected_firma().to_string(),
                    ui.get_selected_ihale().to_string(),
                ));
            }
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
            conn.query_row(
                "SELECT COALESCE(\"IKN\",''), COALESCE(\"Yuklenici Firma\",''), COALESCE(\"Ihale Adi\",'') FROM data WHERE rowid=?1",
                [rowid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| e.to_string())
        })();
        match result {
            Ok((ikn, firma, ihale)) => {
                if ikn.trim().is_empty() && firma.trim().is_empty() {
                    ui.set_status("Filtrelenecek ihale seçili değil".into());
                    return;
                }
                // İşlem adımı filtrelerini sıfırla (Python: step_deselect_all)
                ui.set_stepf_ambar(0);
                ui.set_stepf_heyet(0);
                ui.set_stepf_test_basladi(0);
                ui.set_stepf_test_sonucu(0);
                ui.set_stepf_kabul_imza(0);
                ui.set_stepf_kabul(0);
                ui.set_stepf_fatura(0);
                ui.set_stepf_odeme(0);
                // Kart filtresi Güncel sekmesine aittir; Tüm sekmesinin filtresine dokunmaz.
                ui.set_guncel_filter_text(ikn.clone().into());
                // Filtre ilk uygulandığında yalnızca devam eden (ödeme emri hazırlanmamış) kayıtlar
                ui.set_show_all_active(false);
                // Firma seç, filtreyi uygula (tender listesi firma değişince yeniden kurulur)
                let firm_idx = find_option_index_model(&ui.get_guncel_firm_options(), &firma);
                ui.set_guncel_firm_filter_index(firm_idx);
                // Güncel sekmesine geç (filtre sonucu Güncel kartlarında görünür)
                if ui.get_active_tab() != 0 {
                    ui.set_active_tab(0);
                }
                ui.invoke_load_data();
                // İhale seç, tekrar uygula
                if !ihale.is_empty() {
                    let tender_idx = find_option_index_model(&ui.get_guncel_tender_options(), &ihale);
                    ui.set_guncel_tender_filter_index(tender_idx);
                    ui.invoke_apply_filter();
                }
                ui.set_tender_filter_active(true);
                ui.set_tender_filter_rowid(rowid);
                ui.set_status(format!("Filtre uygulandı: {} / {}", ikn, firma).into());
            }
            Err(e) => ui.set_status(format!("HATA: {}", e).into()),
        }
    });

    // login
    let ui_weak = ui.as_weak();
    ui.on_login(move || {
        let Some(ui) = ui_weak.upgrade() else { return; };
        let username = ui.get_username().to_string();
        let password = ui.get_password().to_string();

        let db_path = resolve_db_path();
        let result = (|| -> Result<(String, String), String> {
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|e| e.to_string())?;
            let (stored, role): (String, String) = conn
                .query_row(
                    "SELECT password, role FROM users WHERE username = ?",
                    [&username],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|_| "Kullanıcı bulunamadı".to_string())?;
            if !verify_password(&password, &stored) {
                return Err("Şifre hatalı".to_string());
            }
            Ok((username.clone(), role))
        })();

        match result {
            Ok((u, r)) => {
                // Kayıtlı giriş / otomatik giriş ayarlarını kaydet
                let remember = ui.get_remember_me();
                let auto_login = ui.get_auto_login();
                if remember || auto_login {
                    let db_path2 = resolve_db_path();
                    if let Ok(conn) = rusqlite::Connection::open(&db_path2) {
                        if let Ok(stored) = conn.query_row("SELECT password FROM users WHERE username=?1", [&u], |rr| rr.get::<_, String>(0)) {
                            save_login_settings(&u, &stored, remember || auto_login, auto_login);
                        }
                    }
                } else {
                    clear_login_settings();
                }
                apply_user_context(&ui, &u, &r);
                load_ui_settings_for_user(&ui, &u);
                ui.set_active_tab(0);
                ui.set_logged_in(true);
                ui.set_login_error("".into());
                ui.set_password("".into());
                // active session count
                let db_path3 = resolve_db_path();
                if let Ok(conn) = rusqlite::Connection::open(&db_path3) {
                    let active: i64 = conn.query_row("SELECT COUNT(*) FROM active_sessions", [], |r| r.get(0)).unwrap_or(0);
                    ui.set_active_count(active.to_string().into());
                }
                ui.set_status("Giriş başarılı".into());
                ui.invoke_load_data();
            }
            Err(e) => {
                ui.set_login_error(e.into());
            }
        }
    });

    // Startup DB smoke test.
    let db_path = resolve_db_path();
    let startup_msg = (|| -> Result<(i64, i64), String> {
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM data", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let active: i64 = conn.query_row("SELECT COUNT(*) FROM active_sessions", [], |r| r.get(0)).unwrap_or(0);
        Ok((n, active))
    })();
    match startup_msg {
        Ok((n, active)) => { ui.set_status(format!("DB: {} kayıt", n).into()); ui.set_active_count(active.to_string().into()); },
        Err(e) => ui.set_status(format!("DB HATA: {}", e).into()),
    }
    // Uygulama açılışta "Ekranı Kapla" (maximize) durumunda başlasın.
    ui.window().set_maximized(true);
    let ui_weak_max = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(300), move || {
        if let Some(ui) = ui_weak_max.upgrade() {
            ui.window().set_maximized(true);
        }
    });
    // Otomatik girişte ilk kare/veri yüklemesi gecikirse diye ikinci deneme.
    let ui_weak_max2 = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(1200), move || {
        if let Some(ui) = ui_weak_max2.upgrade() {
            if !ui.window().is_maximized() {
                ui.window().set_maximized(true);
            }
        }
    });
    ui.run()
}
#[cfg(test)]
mod tests {
    #[test]
    fn ihale_list_options_reads_db_lists() {
        let db = std::path::Path::new("../../veriler.db");
        if !db.exists() {
            eprintln!("veriler.db yok, test atlandı");
            return;
        }
        let turler = super::ihale_list_options_from(db, "ihale_turu_list", "Ihale Turu");
        assert_eq!(turler.first().map(|v| v.to_string()), Some(String::new()), "ilk seçenek boş olmalı");
        assert!(turler.iter().any(|v| v == "Mal Alımı"), "Mal Alımı listede yok: {:?}", turler);
        assert!(turler.iter().any(|v| v == "Hizmet Alımı"));
        eprintln!("ihale türü seçenekleri: {:?}", turler);

        let usuller = super::ihale_list_options_from(db, "ihale_usulu_list", "Ihale Usulu");
        assert_eq!(usuller.first().map(|v| v.to_string()), Some(String::new()));
        assert!(usuller.iter().any(|v| v == "Açık İhale"), "Açık İhale listede yok: {:?}", usuller);
        assert!(usuller.iter().any(|v| v == "Doğrudan Temin 22/B"));
        eprintln!("ihale usulü seçenekleri: {:?}", usuller);
    }

    #[test]
    fn ambar_and_lab_multiselect_options_read_db() {
        let db = std::path::Path::new("../../veriler.db");
        if !db.exists() {
            eprintln!("veriler.db yok, test atlandı");
            return;
        }
        let ambar_names = super::ambar_names_from(db);
        assert!(!ambar_names.is_empty(), "ambarlar tablosu boş olmamalı");
        assert!(
            ambar_names.iter().any(|n| n.contains("Ambarı")),
            "ambar adları beklenen biçimde değil: {:?}",
            ambar_names
        );
        let (title, opts) = super::top_ms_options_for(db, "edit-ambar", "");
        assert_eq!(title, "Teslim Ambarı Seçimi");
        let labels: Vec<String> = opts.iter().map(|o| o.label.to_string()).collect();
        assert_eq!(labels, ambar_names, "ambar seçenekleri ambarlar tablosundan gelmeli");
        assert!(
            !labels.iter().any(|l| l.starts_with("Seçenek")),
            "yer tutucu seçenek kalmamalı: {:?}",
            labels
        );
        assert!(opts.iter().all(|o| !o.checked), "boş mevcut değerde hiçbiri seçili olmamalı");

        let lab_names = super::lab_names_from(db);
        assert_eq!(
            lab_names,
            vec!["İSTON A.Ş.", "Mhg Lab.", "Royaltest", "Teknolab", "TSE", "UGETAM A.Ş."]
        );
        let (title, opts) = super::top_ms_options_for(db, "edit-test-lab", "UGETAM, TSE");
        assert_eq!(title, "Laboratuvar Seçimi");
        let checked: Vec<String> = opts.iter().filter(|o| o.checked).map(|o| o.label.to_string()).collect();
        assert_eq!(checked, vec!["TSE", "UGETAM"], "mevcut lab seçimleri işaretlenmeli: {:?}", checked);

        // Tabloda olmayan özel değer korunur ve işaretli gelir.
        let (_, opts) = super::top_ms_options_for(db, "edit-test-sonuc-lab", "Özel Lab");
        let checked: Vec<String> = opts.iter().filter(|o| o.checked).map(|o| o.label.to_string()).collect();
        assert_eq!(checked, vec!["Özel Lab"]);
        assert_eq!(opts.len(), lab_names.len() + 1);
    }

    #[test]
    fn quick_status_lab_targets_read_db_as_multiselect() {
        let db = std::path::Path::new("../../veriler.db");
        if !db.exists() {
            eprintln!("veriler.db yok, test atlandı");
            return;
        }
        let labs = super::lab_names_from(db);
        assert_eq!(
            labs,
            vec!["İSTON A.Ş.", "Mhg Lab.", "Royaltest", "Teknolab", "TSE", "UGETAM A.Ş."]
        );
        for target in ["q-test-lab", "q-test-sonuc-lab"] {
            let (title, opts) = super::top_ms_options_for(db, target, "UGETAM, TSE");
            assert_eq!(title, "Laboratuvar Seçimi");
            let labels: Vec<String> = opts.iter().map(|o| o.label.to_string()).collect();
            assert_eq!(&labels[..labs.len()], labs.as_slice(), "{} seçenekleri labs tablosundan gelmeli", target);
            assert_eq!(labels.last().map(String::as_str), Some("UGETAM"), "eski değer korunmalı");
            let checked: Vec<String> =
                opts.iter().filter(|o| o.checked).map(|o| o.label.to_string()).collect();
            assert_eq!(checked, vec!["TSE", "UGETAM"], "{} mevcut seçimleri işaretlenmeli", target);
        }
    }

    fn detail_test_row(
        rowid: i32,
        ikn: &str,
        parti_no: &str,
        teslim: &str,
        tutar: &str,
        ambar: &str,
        ihale: &str,
    ) -> super::TenderRow {
        super::TenderRow {
            rowid,
            selected: false,
            ikn: ikn.into(),
            firma: "Firma".into(),
            ihale: ihale.into(),
            parti_no: parti_no.into(),
            teslim: teslim.into(),
            miktar: "0,00".into(),
            tutar: tutar.into(),
            durum: "Bekliyor".into(),
            ambar: ambar.into(),
            s_ambar: false,
            s_heyet: false,
            s_test_basladi: false,
            s_test_sonucu: false,
            s_kabul_imza: false,
            s_kabul: false,
            s_fatura: false,
            s_odeme: false,
            sozlesme_tarihi: "".into(),
            aciklama: "".into(),
            son_guncelleme: "".into(),
            teslim_suresi: "".into(),
            test_lab: "".into(),
            test_sonuc_lab: "".into(),
            tarih_durum: "normal".into(),
            ihale_tarihi: "".into(),
            ise_baslama: "".into(),
            ihale_tarihi_tr: "".into(),
            ise_baslama_tr: "".into(),
            malzeme: "".into(),
            ihale_turu: "-".into(),
            ihale_usulu: "-".into(),
            yak_maliyet: "0,00".into(),
            cari_no: "".into(),
            proje_no: "".into(),
            kart_no: "".into(),
        }
    }

    #[test]
    fn detail_rows_sort_by_clicked_column() {
        let mut rows = vec![
            detail_test_row(1, "2026/2", "2", "20.03.2026", "1.000,00", "Beta", "Z ihale"),
            detail_test_row(2, "2026/1", "10", "10.01.2026", "3.000,00", "Alfa", "A ihale"),
            detail_test_row(3, "2026/3", "1", "30.06.2026", "2.000,00", "Ceta", "M ihale"),
        ];

        super::sort_detail_rows(&mut rows, 1, false);
        assert_eq!(
            rows.iter().map(|r| r.parti_no.to_string()).collect::<Vec<_>>(),
            vec!["1", "2", "10"]
        );

        super::sort_detail_rows(&mut rows, 3, false);
        assert_eq!(
            rows.iter().map(|r| r.tutar.to_string()).collect::<Vec<_>>(),
            vec!["1.000,00", "2.000,00", "3.000,00"]
        );

        super::sort_detail_rows(&mut rows, 4, true);
        assert_eq!(
            rows.iter().map(|r| r.ambar.to_string()).collect::<Vec<_>>(),
            vec!["Ceta", "Beta", "Alfa"]
        );
    }

    #[test]
    fn money_live_formatting_keeps_typing() {
        use super::format_money_live;
        // Kullanıcı sırayla yazıyor: her adımda biçimlenmiş metnin sonuna hane eklenir.
        let mut v = String::new();
        for ch in "123456".chars() {
            v = format_money_live(&format!("{}{}", v, ch));
            assert_eq!(v.len(), v.chars().count(), "ASCII olmayan karakter: {}", v);
        }
        assert_eq!(v, "123.456");

        let mut v = String::new();
        for ch in "1234567890".chars() {
            v = format_money_live(&format!("{}{}", v, ch));
        }
        assert_eq!(v, "1.234.567.890");

        assert_eq!(format_money_live("1234"), "1.234");
        assert_eq!(format_money_live("1234,5"), "1.234,5");
        assert_eq!(format_money_live("1234,"), "1.234,");
        assert_eq!(format_money_live("1234,567"), "1.234,56");
        assert_eq!(format_money_live("12.354"), "12.354");
        assert_eq!(format_money_live(""), "");
        assert_eq!(format_money_live("abc"), "");
    }

    #[test]
    fn firm_detail_total_matches_firm_summary_volume() {
        // Firma Özetleri "Toplam Tutar" sütunu (fmt_money) ile Detay penceresi
        // "Toplam Sözleşme Tutarı" aynı tutarı ve TR biçimini göstermeli.
        // Eski hata: format_money_live("104808250.00") noktayı binlik sanıp 10.480.825.000 üretiyordu.
        let total = 104808250.00_f64 + 1234.50_f64;
        assert_eq!(super::firm_detail_total_text(total), "104.809.484,50 TL");
        assert_eq!(
            super::firm_detail_total_text(total),
            format!("{} TL", super::fmt_money(total)),
        );
    }

    #[test]
    fn tender_sort_toplam_and_kalan_columns() {
        let mk = |toplam: &str, kalan: &str| super::TenderSummaryRow {
            selected: false,
            ikn: "2026/1".into(),
            firma: "Firma".into(),
            ihale: "İhale".into(),
            ihale_tarihi: "".into(),
            sozlesme_tarihi: "".into(),
            ise_baslama: "".into(),
            teslim_suresi: "".into(),
            is_sonu: "".into(),
            yaklasik_maliyet: "".into(),
            sozlesme_tutari: "".into(),
            toplam_parti: toplam.into(),
            kalan_parti: kalan.into(),
        };
        let mut rows = vec![mk("10", "2"), mk("2", "10"), mk("10", "1"), mk("2", "3")];

        // Sütun 10 = "Toplam": yalnızca toplam_parti'ye göre (eşitlikte kalan_parti).
        super::sort_tender_summary_rows(&mut rows, 10, false);
        assert_eq!(
            rows.iter().map(|r| (r.toplam_parti.as_str(), r.kalan_parti.as_str())).collect::<Vec<_>>(),
            vec![("2", "3"), ("2", "10"), ("10", "1"), ("10", "2")]
        );

        // Sütun 11 = "Kalan": yalnızca kalan_parti'ye göre (eşitlikte toplam_parti).
        super::sort_tender_summary_rows(&mut rows, 11, false);
        assert_eq!(
            rows.iter().map(|r| (r.toplam_parti.as_str(), r.kalan_parti.as_str())).collect::<Vec<_>>(),
            vec![("10", "1"), ("10", "2"), ("2", "3"), ("2", "10")]
        );
        super::sort_tender_summary_rows(&mut rows, 11, true);
        assert_eq!(
            rows.iter().map(|r| (r.toplam_parti.as_str(), r.kalan_parti.as_str())).collect::<Vec<_>>(),
            vec![("2", "10"), ("2", "3"), ("10", "2"), ("10", "1")]
        );
    }

    #[test]
    fn firm_and_log_search_filters_case_insensitive() {
        let mk_firm = |name: &str, volume: &str| super::FirmRow {
            name: name.into(),
            tender_count: "1".into(),
            part_count: "2".into(),
            volume: volume.into(),
        };
        let firms = vec![
            mk_firm("Erkon Döküm İnşaat", "200.000,00"),
            mk_firm("AVE Döküm", "1.000.000,00"),
            mk_firm("BAŞKA Firma", "300.000,00"),
        ];
        assert_eq!(super::filter_firm_rows(&firms, "erkon").len(), 1);
        assert_eq!(super::filter_firm_rows(&firms, "İNŞAAT").len(), 1);
        assert_eq!(super::filter_firm_rows(&firms, "ave").len(), 1);
        assert_eq!(super::filter_firm_rows(&firms, "yok").len(), 0);
        assert_eq!(super::filter_firm_rows(&firms, "  ").len(), 3);
        let sorted = super::firm_rows_for_search(&firms, "döküm", 3, true);
        assert_eq!(sorted[0].name.as_str(), "AVE Döküm");

        let logs = vec![
            super::LogRow {
                timestamp: "2026-12-24 10:00:00".into(),
                user: "admin".into(),
                action: "Silme".into(),
                details: "IKN: 2026/12345 | Firma: Erkon".into(),
            },
            super::LogRow {
                timestamp: "2026-12-23 09:00:00".into(),
                user: "halil".into(),
                action: "Ekleme".into(),
                details: "Yeni ihale".into(),
            },
        ];
        assert_eq!(super::filter_log_rows(&logs, "2026/12345").len(), 1);
        assert_eq!(super::filter_log_rows(&logs, "ADMIN").len(), 1);
        assert_eq!(super::filter_log_rows(&logs, "silme").len(), 1);
        assert_eq!(super::filter_log_rows(&logs, "halil").len(), 1);
        assert_eq!(super::filter_log_rows(&logs, "xyzq").len(), 0);
        assert_eq!(super::filter_log_rows(&logs, "  ").len(), 2);
    }

    #[test]
    fn calendar_search_and_summary_marks_red_when_payment_missing() {
        let mk = |ikn: &str, firma: &str, teslim: &str, kabul: bool, odeme: bool| super::TenderRow {
            ikn: ikn.into(),
            firma: firma.into(),
            teslim: teslim.into(),
            s_kabul: kabul,
            s_odeme: odeme,
            ..Default::default()
        };
        let rows = vec![
            mk("2026/1", "Erkon Döküm", "2026-11-20", false, false),
            mk("2026/2", "Erkon Döküm", "2026-11-20", false, true),
            mk("2026/3", "AVE Döküm", "2026-11-25", true, false),
            mk("2026/4", "BAŞKA Firma", "2026-12-01", false, false),
        ];
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 24).unwrap();
        let counts = super::cal_summarize_rows(&rows, today);
        let d20 = counts.get("2026-11-20").copied().unwrap();
        assert_eq!(d20, (2, 1, true)); // 1 ödenmemiş var
        let d25 = counts.get("2026-11-25").copied().unwrap();
        assert_eq!(d25, (1, 0, true)); // ödeme belgesi yok => kırmızı
        let d01 = counts.get("2026-12-01").copied().unwrap();
        assert_eq!(d01, (1, 0, true)); // ödeme belgesi yok => kırmızı (30 gün şartı yok)

        let days = super::cal_build_days(&counts, 2026, 11);
        // 1 Kasım 2026 Pazar -> Pazartesi başlangıçlı takvimde sütun 6, 20 Kasım indeks 25.
        assert_eq!(days[25].num, 20);
        assert_eq!(days[25].count, 2);
        assert_eq!(days[25].paid, 1);
        assert!(days[25].red);
        let d25cell = days.iter().find(|d| d.num == 25).unwrap();
        assert!(d25cell.red);

        let needle = super::search_key("erkon");
        assert!(super::tender_matches_search_needle(&rows[0], &needle));
        assert!(!super::tender_matches_search_needle(&rows[2], &needle));
        let turkish = super::search_key("İNŞAAT");
        let mut r = mk("2026/5", "İnşaat A.Ş.", "2026-12-02", false, false);
        assert!(super::tender_matches_search_needle(&r, &turkish));
        r.firma = "BAŞKA".into();
        assert!(!super::tender_matches_search_needle(&r, &turkish));
    }

    #[test]
    fn load_all_rows_reads_real_schema() {
        let db = std::path::Path::new("../../veriler.db");
        if !db.exists() {
            eprintln!("veriler.db yok, test atlandı");
            return;
        }
        // Gerçek DB'ye yalnız kopya üzerinden erişilir; tüm okuma/yazma testleri kopyada çalışır.
        let tmp = std::path::PathBuf::from("/tmp/opencode/presence_test.db");
        let _ = std::fs::create_dir_all("/tmp/opencode");
        std::fs::copy(db, &tmp).expect("kopya DB");
        std::env::set_var("IHALE_DB_PATH", &tmp);
        let rows = super::load_all_rows().expect("load_all_rows başarısız");
        assert!(!rows.is_empty(), "kayıt yok");
        eprintln!("yüklenen kayıt: {}", rows.len());

        let (tenders, total, remaining) = super::load_tender_summaries(0, "").expect("load_tender_summaries başarısız");
        assert!(!tenders.is_empty(), "sözleşme yok");
        assert!(total > 0.0, "sözleşme toplamı 0");
        assert!(remaining >= 0.0);
        eprintln!("sözleşme: {}, toplam: {:.2}, kalan: {:.2}", tenders.len(), total, remaining);

        let first = &tenders[0];
        let (parts, _pending) = super::load_parts_for(&first.ikn, &first.firma).expect("load_parts_for başarısız");
        assert!(!parts.is_empty(), "parti yok");
        eprintln!("ilk sözleşme partisi: {}", parts.len());

        // Aynı IKN+Firma için satır sayısı (duplicate onayı bu sayıyı kullanır).
        let dup = super::count_tender_rows(&first.ikn, &first.firma);
        assert!(dup > 0, "count_tender_rows 0 döndü");
        eprintln!("aynı IKN+Firma kayıt sayısı: {}", dup);

        // Presence: kopya DB üzerinde ekle/sil (gerçek DB'ye dokunmaz)
        super::presence_start("test_user", "admin");
        let conn = rusqlite::Connection::open(&tmp).unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM active_sessions WHERE username='test_user'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "presence kaydı yok");
        super::presence_stop();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM active_sessions WHERE username='test_user'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "presence silinmedi");
        drop(conn);

        // Batch ekleme (Python NewBatchDialog paritesi): miras + teslim süresi + ardışık parti no.
        let (ikn, firma, ihale) = {
            let c = rusqlite::Connection::open(&tmp).unwrap();
            c.query_row(
                "SELECT \"IKN\", \"Yuklenici Firma\", \"Ihale Adi\" FROM data \
                 WHERE \"Ise Baslama Tarihi\" IS NOT NULL AND TRIM(\"Ise Baslama Tarihi\") <> '' \
                 ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .unwrap()
        };
        let max_no: i32 = {
            let c = rusqlite::Connection::open(&tmp).unwrap();
            c.query_row(
                "SELECT COALESCE(MAX(CAST(\"Parti No\" AS INTEGER)),0) FROM data WHERE \"IKN\"=?1 AND \"Yuklenici Firma\"=?2",
                rusqlite::params![ikn, firma],
                |r| r.get(0),
            )
            .unwrap()
        };
        let added = super::insert_batch_rows(&ikn, &firma, &ihale, 2, 10, "", "1.000", Some(5000.0), "TEST-BATCH", "test_user")
            .expect("insert_batch_rows başarısız");
        assert_eq!(added, 2, "batch satır sayısı");

        {
            let c = rusqlite::Connection::open(&tmp).unwrap();
            let mut stmt = c
                .prepare(
                    "SELECT CAST(\"Parti No\" AS INTEGER), \"Parti Son Teslim Tarihi\", \
                     \"Parti Teslim Suresi\", \"Ise Baslama Tarihi\", \"SonGuncelleme\" \
                     FROM data WHERE \"Aciklama\"='TEST-BATCH' ORDER BY rowid",
                )
                .unwrap();
            let got: Vec<(i32, String, Option<String>, Option<String>, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .unwrap()
                .flatten()
                .collect();
            assert_eq!(got.len(), 2, "batch kaydı yok");
            assert_eq!(got[0].0, max_no + 1, "ilk parti no");
            assert_eq!(got[1].0, max_no + 2, "ikinci parti no");
            let d1 = chrono::NaiveDate::parse_from_str(&got[0].1[..10], "%Y-%m-%d").unwrap();
            let d2 = chrono::NaiveDate::parse_from_str(&got[1].1[..10], "%Y-%m-%d").unwrap();
            assert_eq!((d2 - d1).num_days(), 10, "termin aralığı");
            let ise = got[0].3.as_ref().expect("işe başlama miras alınmadı");
            let ise_d = chrono::NaiveDate::parse_from_str(&ise[..10], "%Y-%m-%d").unwrap();
            let beklenen = format!("{} Gün", (d1 - ise_d).num_days() + 1);
            assert_eq!(got[0].2.as_deref(), Some(beklenen.as_str()), "teslim süresi hesabı");
            assert!(got[0].4.starts_with("Kayıt: test_user"), "SonGuncelleme audit: {}", got[0].4);
            drop(stmt);
            c.execute("DELETE FROM data WHERE \"Aciklama\"='TEST-BATCH'", []).unwrap();
        }
        eprintln!("batch ekleme/miras/teslim süresi: ok");

        let _ = std::fs::remove_file(&tmp);
        eprintln!("presence ekle/sil: ok");
    }

    #[test]
    fn firma_filter_two_rows_per_tender() {
        // Filtre, toplam ilk 2 kaydı değil her IKN için en fazla 2 kaydı tutar.
        let rows = vec![
            detail_test_row(1, "2026/1", "1", "10.01.2026", "1.000,00", "A", "a"),
            detail_test_row(2, "2026/1", "2", "10.01.2026", "1.000,00", "A", "a"),
            detail_test_row(3, "2026/1", "3", "10.01.2026", "1.000,00", "A", "a"),
            detail_test_row(4, "2026/2", "1", "10.01.2026", "1.000,00", "A", "b"),
            detail_test_row(5, "2026/2", "2", "10.01.2026", "1.000,00", "A", "b"),
            detail_test_row(6, "2026/3", "1", "10.01.2026", "1.000,00", "A", "c"),
        ];
        let limited = super::limit_rows_per_tender(rows, 2);
        let mut per_ikn: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for r in &limited {
            *per_ikn.entry(r.ikn.to_string()).or_insert(0) += 1;
        }
        assert_eq!(per_ikn.get("2026/1"), Some(&2));
        assert_eq!(per_ikn.get("2026/2"), Some(&2));
        assert_eq!(per_ikn.get("2026/3"), Some(&1));
        assert_eq!(limited.len(), 5);
    }

    #[test]
    fn bulk_date_order_validation_blocks_invalid_dates() {
        // Eski başlama/süre yok → yeni başlama teslimden sonra kalıyorsa yakalanır.
        let rec = super::BulkRecord {
            rowid: 7,
            teslim: "2026-01-10".into(),
            sozlesme: "2025-12-01".into(),
            ..Default::default()
        };
        let inv = super::bulk_invalid_date_order(&[rec.clone()], false, "", true, "2026-02-01");
        assert_eq!(inv, vec![(7, "2026-01-10".to_string())]);
        assert!(super::bulk_invalid_date_order(&[rec.clone()], false, "", true, "2026-01-01").is_empty());

        // Eski başlama + süre varsa teslim yeni başlamaya göre yeniden hesaplanır → geçerli.
        let rec2 = super::BulkRecord {
            ise_baslama: "2025-12-15".into(),
            sure: "27 Gün".into(),
            ..rec.clone()
        };
        assert!(super::bulk_invalid_date_order(&[rec2], false, "", true, "2027-01-01").is_empty());

        // Sözleşme geriye kaydırılınca teslim, işe başlamadan önce kalıyorsa yakalanır.
        let rec3 = super::BulkRecord {
            rowid: 9,
            teslim: "2026-01-10".into(),
            sozlesme: "2026-01-10".into(),
            ise_baslama: "2026-01-10".into(),
            sure: "1 Gün".into(),
            ..Default::default()
        };
        let inv3 = super::bulk_invalid_date_order(&[rec3], true, "2025-12-01", false, "");
        assert_eq!(inv3, vec![(9, "2025-12-01".to_string())]);
        eprintln!("toplu tarih sırası doğrulaması: ok");
    }

    #[test]
    fn parity_helpers() {
        assert_eq!(super::date_add_days("2026-01-31", 1), "2026-02-01");
        assert_eq!(super::date_add_days("2026-12-31", 1), "2027-01-01");
        assert_eq!(super::date_add_days("", 1), "");
        assert_eq!(super::date_add_days("bozuk", 1), "bozuk");

        let b = chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let t = chrono::NaiveDate::from_ymd_opt(2026, 1, 31).unwrap();
        assert_eq!(super::calc_teslim_suresi(Some(b), Some(t)), "31 Gün");
        assert_eq!(super::calc_teslim_suresi(Some(t), Some(b)), "");
        assert_eq!(super::calc_teslim_suresi(None, Some(t)), "");

        // Python format_date_tr / Cari-Proje-Kart biçimi
        assert_eq!(super::fmt_date("2026-01-31"), "31.01.2026");
        assert_eq!(super::fmt_date("2026-01-31 10:20:30"), "31.01.2026");
        assert_eq!(super::fmt_date("31.01.2026"), "31.01.2026");
        assert_eq!(super::fmt_date(""), "");
        assert_eq!(super::iso_date("2026-01-31 10:20:30"), "2026-01-31");
        assert_eq!(super::format_int_no("1234567"), "1.234.567");
        assert_eq!(super::format_int_no("1.234.567"), "1.234.567");
        assert_eq!(super::format_int_no("0001234"), "1.234");
        assert_eq!(super::format_int_no("A-12"), "A-12");
        assert_eq!(super::format_int_no(""), "");
        eprintln!("tarih/süre/sayı yardımcıları: ok");
    }

    #[test]
    fn money_model_values_are_tr_formatted_without_tl() {
        assert_eq!(super::display_yak_maliyet("104808250.00"), "104.808.250,00");
        assert!(!super::display_yak_maliyet("104808250.00").contains("TL"));
        assert_eq!(super::fmt_money(104_808_250.0), "104.808.250,00");
        assert!((super::parse_money_to_f64("104.808.250,00") - 104_808_250.0).abs() < 0.01);
        assert!((super::parse_money_to_f64("104.808.250,00 TL") - 104_808_250.0).abs() < 0.01);
    }
}
