-- Adds attachment analysis, new spoofing methods and analyst feedback. Additive only.

ALTER TABLE spoofed MODIFY method ENUM('lookalike','levenshtein','domain_lookalike','display_name','legacy') NOT NULL DEFAULT 'legacy';

CREATE TABLE IF NOT EXISTS attachments (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NOT NULL,
  filename VARCHAR(255) NOT NULL,
  content_type VARCHAR(127) NOT NULL,
  size_bytes INT UNSIGNED NOT NULL DEFAULT 0,
  sha256 CHAR(64) NOT NULL,
  risk_level ENUM('low','medium','high') NOT NULL,
  risk_reason VARCHAR(255) NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_attachments_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_attachments_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_attachments_scan (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS verdict_feedback (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NOT NULL,
  agrees TINYINT(1) NOT NULL,
  expected_classification ENUM('safe','suspicious','spoofed','malicious') NULL,
  note VARCHAR(500) NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_feedback_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_feedback_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  UNIQUE KEY uq_feedback_user_scan (user_id, scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
