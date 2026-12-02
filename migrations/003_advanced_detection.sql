-- VirusTotal file-hash results per attachment. Additive only.
ALTER TABLE attachments
  ADD COLUMN vt_status ENUM('completed','not_found','unconfigured','rate_limited','error','timeout') NULL,
  ADD COLUMN vt_malicious INT UNSIGNED NULL;
