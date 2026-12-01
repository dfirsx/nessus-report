# Nessus Report v7

Instalasi mandiri hasil salinan v7 dari `/opt/nessus-parserv5` beserta seluruh
perbaikan (pemetaan rulebook, narasi temuan, DOCX, dll). Fitur "Host Tanpa Temuan" sengaja dihapus total di v7.

- Port: **1347**
- Service systemd user: `nessus-parserv7.service`
- Akses: http://HOST:1347/
- Data & rulebook: `data/reports.db`, `data/list_findings_vapt_v4.xlsx`

Perintah:

```bash
export XDG_RUNTIME_DIR=/run/user/1000
systemctl --user status nessus-parserv7.service
```

Catatan: `SECRET_KEY` sengaja disamakan dengan v5 agar kredensial Nessus
ter-enkripsi di database tetap bisa didekripsi. v5 di port 1344 tidak diubah.
