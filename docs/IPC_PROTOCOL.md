# CyroWall Yerel IPC Protokolü (`docs/IPC_PROTOCOL.md`)

**Faz:** 10 — Kullanıcı deneyimi  
**Şema sürümü:** `v1` (`IPC_SCHEMA_VERSION = 1`)  
**İlgili kararlar:** [ADR-003](./adr/ADR-003-privileged-daemon-ve-kullanici-oturumu-arayuzu.md) · [ADR-007](./adr/ADR-007-askiya-alinan-surec-sahipligi-ve-emergency-resume.md) · [ADR-013](./adr/ADR-013-cli-ve-dbus-bildirim-ux-paneli-karari.md)

---

## 1. Taşıma ve Güvenlik Sınırları

- **Taşıma katmanı:** Yalnızca yerel Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`). Varsayılan yol: `/run/cyrowall/cyrowalld.sock`. Hiçbir TCP/UDP veya localhost HTTP portu açılmaz (`PrivateNetwork=yes`).
- **Dizin ve soket izin doğrulaması:**
  - Hem sunucu (`cyrowalld`) hem istemci (`cyrowallctl`, `cyrowall-agent`) bağlanmadan önce üst dizinin ve soketin sembolik bağ (`symlink`) olmadığını, üst dizinin `world-writable` (`mode & 0o002 == 0`) olmadığını ve gerçek `S_ISSOCK` uç noktası olduğunu doğrular.
  - Üretimde `/run/cyrowall` `root:root` `0755`, soket `LocalUsersWithPeerCred` (`0666`) veya `OwnerAndGroup` (`0660`) olarak açılır; tek kullanıcılı sandbox testlerinde `OwnerOnly` (`0600`) kullanılır.
- **Çekirdek eş kimlik doğrulaması (`SO_PEERCRED`):**
  - Sunucu her bağlantıda `getsockopt(SOL_SOCKET, SO_PEERCRED)` ile çekirdek onaylı `(pid, uid, gid)` alır ve PID yeniden kullanımına karşı `/proc/<pid>/stat` üzerinden `start_time_ticks` okur.
- **Hız sınırlaması (`IpcRateLimiter`):**
  - Monotonik kayan pencere ile UID başına sabit üst sınır (`varsayılan 60 istek / 10 sn`, en fazla `64` eşzamanlı UID kovası). Aşım durumunda istek `CYROWALL-E2002` ile reddedilir.
- **Zaman aşımı ve boyut tavanı:**
  - Okuma/yazma zaman aşımı `2000 ms`.
  - Her çerçeve en fazla `MAX_IPC_FRAME_BYTES = 4096` bayt JSON yükü taşır.

---

## 2. Çerçeveleme (Framing) ve Sürümleme

Soket üzerinde her mesaj **4 baytlık big-endian `u32` uzunluk öneki** ve ardından `1..=4096` baytlık UTF-8 JSON yükünden oluşur:

```text
+-----------------------+------------------------------------------+
| length: u32 (BE, 4 B) | UTF-8 JSON IpcFrame (1..=4096 B)         |
+-----------------------+------------------------------------------+
```

Üst düzey zarf (`#[serde(deny_unknown_fields)]`):

```json
{
  "schema_version": 1,
  "request_id": 7,
  "body": {
    "direction": "request",
    "payload": { "type": "get_status" }
  }
}
```

- Bilinmeyen alanlar (`deny_unknown_fields`), desteklenmeyen `schema_version`, `0` veya `> 4096 B` uzunluk başlıkları ve kontrol karakteri/ANSI kaçış dizisi içeren alanlar anında `CYROWALL-E2002` ile reddedilir.
- **Keyfi komut çalıştırma yok:** Protokolde kabuk komutu, ham komut satırı (`cmdline`) veya keyfi dosya okuma/yazma isteği yapısal olarak mevcut değildir.

---

## 3. İstekler, Yetki Kapsamı ve `polkit` Matrisi

| İstek (`payload.type`) | Kapsam | `polkit` Aksiyonu | UID İzolasyonu ve Ek Güvenlik |
|---|---|---|---|
| `get_status` | `UserReadOnly` | — | Kök etiketleri ve açık incident sayıları çağıran UID'e göre süzülür (`root` tümünü görür). |
| `list_redacted_incidents` | `UserReadOnly` | — | En fazla `16` redakte özet; tam yol/dosya adı yok; UID süzgeci zorunlu. |
| `get_redacted_incident` | `UserReadOnly` | — | Güven düzeyi, kanıt özeti, durdurma sahipliği, güvenli eylemler; tam yol yok. |
| `poll_notifications` | `UserReadOnly` | — | `cyrowall-agent` için en fazla `8` redakte bildirim özeti; UID süzgeci zorunlu. |
| `register_agent` | `UserReadOnly` | — | Kullanıcı oturumu ajanı varlık/kalp atışı kaydı (`AgentLifecycleAudit`). |
| `protect_root` | `PrivilegedPolkit` | `org.cyrowall.manage-scope` | `user_confirmed=true`, sembolik bağ reddi, `/` ve sistem dizini reddi, UID sahipliği (`SR-MULTI-01`), audit kaydı. |
| `unprotect_root` | `PrivilegedPolkit` | `org.cyrowall.manage-scope` | `user_confirmed=true`, UID sahipliği; son kök kaldırılırsa `SUSPEND` otomatik `ALERT_ONLY`'ye düşer. |
| `request_mode_change` | `PrivilegedPolkit` | `org.cyrowall.change-mode` | `user_confirmed=true`; `SUSPEND` için ek `suspend_risk_acknowledged=true` + boş olmayan kapsam; `OFF` asla otomatik `SIGCONT` göndermez. |
| `request_resume` | `PrivilegedPolkit` | `org.cyrowall.resume-process` | `user_confirmed=true`, `pidfd`/start-time/exe doğrulaması, belirsiz sahiplikte `confirm_ambiguous=true`, WAL audit. |
| `report_false_positive` | `PrivilegedPolkit` | `org.cyrowall.review-incident` | UID sahipliği, `ManualReviewAudit` kaydı, kanıta dayalı allowlist uygunluk özeti. |

### `polkit` Fail-Closed Kuralı (`ADR-003`)
- `cyrowalld`, root dışındaki tüm ayrıcalıklı IPC istekleri için `/usr/bin/pkcheck --action-id <id> --process <pid>,<start_time>,<uid>` çağırır (kabuk kullanılmaz).
- `pkcheck` reddederse, `start_time_ticks` doğrulanamazsa veya `polkit` erişilemezse istek **fail-closed** olarak `CYROWALL-E3001` ile reddedilir ve hash zincirli incident günlüğüne `PolicyChangeAudit { authorized: false }` olarak yazılır.
- Root-only hassas ayrıntılar (`cyrowallctl incident show <id> --sensitive`) ayrıcalıksız IPC soketi üzerinden **hiçbir zaman** gönderilmez; `org.cyrowall.view-sensitive` (`auth_admin`) ile doğrudan root-only günlükten denetimli okunur.

---

## 4. Redaksiyon Garantisi (`DH-04`)

- `RedactedIncidentSummary`, `RedactedIncidentDetailWire` ve `RedactedNotificationEvent` doğrulayıcıları tam yol (`/home/`, `/root/`, `/var/lib/cyrowall/`), yol ayracı (`/` kök etiketinde) ve kontrol karakterlerini (`\r`, `\n`, `\x1b`) reddeder.
- `fuzz/fuzz_targets/parse_ipc.rs` hem ham JSON hem uzunluk önekli çerçeve ayrıştırıcısını sürekli fuzz'lar.
