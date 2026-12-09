# KORU Faz 02 — Tek Kullanımlık Fedora VM PoC Paketi

Bu klasör, root/`CAP_SYS_ADMIN`/`CAP_BPF` veya gerçek Btrfs/ext4 bağlama gerektiren Faz 02 deneylerini **ana makineye dokunmadan** tek kullanımlık bir Fedora Workstation VM üzerinde tekrarlanabilir biçimde çalıştırmak için hazırlanmıştır.

## Ön koşullar (yalnızca tek kullanımlık Fedora VM içinde)
```bash
sudo dnf install -y gcc clang bpftool libbpf-devel btrfs-progs e2fsprogs python3
```

## Çalıştırma
```bash
sudo ./02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh
```

## Güvenlik sınırları
- Tüm geçici imajlar ve sentetik dosyalar yalnızca `/tmp/koru-vm-poc-*` altında oluşturulur ve çıkışta temizlenir.
- SELinux, Secure Boot ve kernel lockdown **asla devre dışı bırakılmaz**; mevcut durumları raporlanır.
- Çıktı `02-TEKNIK-FIZIBILITE/poc/vm/vm_poc_report.txt` dosyasına kaydedilir; bu rapor Faz 02'nin VM-bağımlı çıkış kapılarını kapatmak için `docs/POC_RESULTS.md` ve `docs/BENCHMARK_REPORT.md` içine işlenir.
