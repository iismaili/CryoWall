//! Zero-token, deterministic, bilingual (`tr`/`en`) incident template explainer (`Faz 11`).
//!
//! This is CyroWall's permanent default explanation engine:
//! - Zero LLM runtime, zero weights, zero tokens, zero network, sub-millisecond latency.
//! - Uses strictly redacted [`CompressedIncidentDigest`] metadata.
//! - Clearly communicates confidence levels (`high`/`medium`/`low`/`unknown`), untrusted process
//!   names, behavioral signals, evasion alerts, and MVP safety boundaries.

use cyrowall_events::AttributionConfidence;

use crate::explainer::digest::CompressedIncidentDigest;
use crate::ux::Locale;

/// Renders a clear, structured, plain-text deterministic explanation for an incident digest.
pub fn render_deterministic_explanation(
    digest: &CompressedIncidentDigest,
    locale: Locale,
) -> String {
    match locale {
        Locale::Tr => render_tr(digest),
        Locale::En => render_en(digest),
    }
}

fn render_tr(d: &CompressedIncidentDigest) -> String {
    let mut lines = Vec::new();

    let action_desc = if d.is_open_suspended {
        if d.status == "suspend_pending_write_ahead"
            || d.status == "suspended_ambiguous"
            || d.pre_existing_stop_detected
        {
            format!(
                "Olay `{}`: CyroWall '{}' koruma alanında şüpheli dosya etkinliği tespit etti ve süreci askıya alma akışını çalıştırdı (durum: {}; durdurma sahipliği BELİRSİZ — manuel doğrulama gerekir).",
                d.incident_id, d.protected_root_label, d.status
            )
        } else {
            format!(
                "Olay `{}`: CyroWall '{}' koruma alanında yüksek riskli toplu dosya değişikliği nedeniyle süreci geçici olarak askıya aldı (`{}`).",
                d.incident_id, d.protected_root_label, d.cyrowall_action
            )
        }
    } else {
        format!(
            "Olay `{}`: CyroWall '{}' koruma alanında şüpheli dosya etkinliği için yalnızca uyarı kaydı oluşturdu (eylem: `{}`, durum: `{}`; hiçbir süreç sonlandırılmadı).",
            d.incident_id, d.protected_root_label, d.cyrowall_action, d.status
        )
    };
    lines.push(action_desc);

    let loss_part = match d.files_lost_before_stop {
        Some(n) => format!(", durdurma öncesi etkilenen tahmini dosya: {n}"),
        None => String::new(),
    };
    lines.push(format!(
        "Risk özeti: seviye={}, skor={}, etkilenen dosya sayısı={}{}.",
        d.risk_level, d.risk_score, d.affected_file_count, loss_part
    ));

    let conf_text = match d.confidence {
        AttributionConfidence::High => {
            "yüksek (olay anında süreç kimliği ve yürütülebilir dosya kanıtları tutarlı; kesin adli kanıt iddiası değildir)"
        }
        AttributionConfidence::Medium => {
            "orta (ana süreç doğrulandı ancak ikincil oturum/üst-zincir bağlamı kısmi)"
        }
        AttributionConfidence::Low => {
            "düşük (zayıf veya geç yakalanan kimlik kanıtı; CyroWall düşük güvende otomatik askıya alma yapmaz)"
        }
        AttributionConfidence::Unknown => {
            "unknown / belirsiz (yeterli kimlik kanıtı yok; CyroWall tahmin yürütmez ve otomatik müdahale yapmaz)"
        }
    };
    let exe_desc = d.exe_basename.as_deref().unwrap_or("doğrulanmadı");
    let mut id_notes = Vec::new();
    if d.exe_deleted {
        id_notes.push("silinmiş ikili");
    }
    if d.exe_memfd {
        id_notes.push("memfd bellek içi ikili");
    }
    if d.comm_spoofed {
        id_notes.push("süreç adı (comm) ile ikili adı uyumsuz");
    }
    if let Some(ref interp) = d.interpreter_name {
        id_notes.push("yorumlayıcı tabanlı süreç");
        let _ = interp;
    }
    let notes_suffix = if id_notes.is_empty() {
        String::new()
    } else {
        format!(" [uyarılar: {}]", id_notes.join(", "))
    };
    lines.push(format!(
        "Kaynak atfı: güven={}, ikili taban adı='{}', güvenilmeyen süreç adı='{}'{}.",
        conf_text, exe_desc, d.untrusted_process_comm, notes_suffix
    ));

    if !d.top_evidence.is_empty() {
        let ev_list: Vec<String> = d
            .top_evidence
            .iter()
            .map(|e| {
                if e.weight > 0 {
                    format!("{} (+{}): {}", e.signal, e.weight, e.summary)
                } else if e.weight < 0 {
                    format!("{} ({}): {}", e.signal, e.weight, e.summary)
                } else {
                    e.summary.clone()
                }
            })
            .collect();
        lines.push(format!(
            "Öne çıkan kanıtlar ({}/{}): {}.",
            d.top_evidence.len(),
            d.evidence_total_count.max(d.top_evidence.len()),
            ev_list.join("; ")
        ));
    }

    if d.evasion_count > 0 {
        lines.push(format!(
            "Güvenlik uyarısı: Askıya alınan süreç {} kez beklenmedik biçimde yeniden devam ettirildi (olası aynı-UID SIGCONT kaçış girişimi).",
            d.evasion_count
        ));
    }
    if d.fan_out_active_peers > 0 {
        lines.push(format!(
            "Bağlam notu: Aynı grupta {} aktif paralel süreç gözlendi; MVP üst/kardeş süreç ağaçlarını otomatik askıya almaz.",
            d.fan_out_active_peers
        ));
    }

    lines.push(
        "Güvenlik sınırı: Bu özet deterministik kurallarla (0 token, LLM'siz) üretilmiştir. CyroWall MVP otomatik SIGKILL, otomatik geri yükleme veya otomatik devam ettirme yapmaz; snapshot yedek değildir."
            .to_owned(),
    );

    lines.join("\n")
}

fn render_en(d: &CompressedIncidentDigest) -> String {
    let mut lines = Vec::new();

    let action_desc = if d.is_open_suspended {
        if d.status == "suspend_pending_write_ahead"
            || d.status == "suspended_ambiguous"
            || d.pre_existing_stop_detected
        {
            format!(
                "Incident `{}`: CyroWall detected suspicious file activity in protected scope '{}' and entered suspension flow (status: {}; stop ownership is AMBIGUOUS — manual verification required).",
                d.incident_id, d.protected_root_label, d.status
            )
        } else {
            format!(
                "Incident `{}`: CyroWall temporarily suspended a process (`{}`) after high-risk bulk file activity in protected scope '{}'.",
                d.incident_id, d.cyrowall_action, d.protected_root_label
            )
        }
    } else {
        format!(
            "Incident `{}`: CyroWall recorded an alert in protected scope '{}' (action: `{}`, status: `{}`; no process was terminated).",
            d.incident_id, d.protected_root_label, d.cyrowall_action, d.status
        )
    };
    lines.push(action_desc);

    let loss_part = match d.files_lost_before_stop {
        Some(n) => format!(", estimated files modified before stop: {n}"),
        None => String::new(),
    };
    lines.push(format!(
        "Risk summary: level={}, score={}, affected files={}{}.",
        d.risk_level, d.risk_score, d.affected_file_count, loss_part
    ));

    let conf_text = match d.confidence {
        AttributionConfidence::High => {
            "high (verified process identity and executable evidence align; not a forensic certainty claim)"
        }
        AttributionConfidence::Medium => {
            "medium (primary process verified, secondary session/lineage context partial)"
        }
        AttributionConfidence::Low => {
            "low (weak or late identity evidence; CyroWall never auto-suspends on low confidence)"
        }
        AttributionConfidence::Unknown => {
            "unknown (insufficient identity evidence; CyroWall refuses to guess or auto-suspend)"
        }
    };
    let exe_desc = d.exe_basename.as_deref().unwrap_or("unverified");
    let mut id_notes = Vec::new();
    if d.exe_deleted {
        id_notes.push("deleted binary");
    }
    if d.exe_memfd {
        id_notes.push("memfd in-memory binary");
    }
    if d.comm_spoofed {
        id_notes.push("untrusted comm mismatches executable");
    }
    if d.interpreter_name.is_some() {
        id_notes.push("interpreter-hosted process");
    }
    let notes_suffix = if id_notes.is_empty() {
        String::new()
    } else {
        format!(" [flags: {}]", id_notes.join(", "))
    };
    lines.push(format!(
        "Source attribution: confidence={}, exe basename='{}', untrusted comm='{}'{}.",
        conf_text, exe_desc, d.untrusted_process_comm, notes_suffix
    ));

    if !d.top_evidence.is_empty() {
        let ev_list: Vec<String> = d
            .top_evidence
            .iter()
            .map(|e| {
                if e.weight > 0 {
                    format!("{} (+{}): {}", e.signal, e.weight, e.summary)
                } else if e.weight < 0 {
                    format!("{} ({}): {}", e.signal, e.weight, e.summary)
                } else {
                    e.summary.clone()
                }
            })
            .collect();
        lines.push(format!(
            "Top evidence ({}/{}): {}.",
            d.top_evidence.len(),
            d.evidence_total_count.max(d.top_evidence.len()),
            ev_list.join("; ")
        ));
    }

    if d.evasion_count > 0 {
        lines.push(format!(
            "Security warning: The suspended process resumed unexpectedly {} time(s) (possible same-UID SIGCONT evasion attempt).",
            d.evasion_count
        ));
    }
    if d.fan_out_active_peers > 0 {
        lines.push(format!(
            "Context note: {} peer process(es) observed in the same group; MVP does not auto-suspend parent/sibling process trees.",
            d.fan_out_active_peers
        ));
    }

    lines.push(
        "Safety boundary: Generated deterministically (0 tokens, no LLM). CyroWall MVP never runs automatic SIGKILL, auto-restore, or auto-resume; snapshots are not backups."
            .to_owned(),
    );

    lines.join("\n")
}
