-- Web platform schema. Additive only: CREATE TABLE IF NOT EXISTS, never DROP or DELETE.
-- Legacy desktop tables (trusted, untrusted, not_spoofed, spoofed, link_files, email_hash)
-- keep their original names and gain a user_id owner in this schema.

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL,
  email VARCHAR(255) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_users_username (username),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_scans (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  email_hash CHAR(64) NOT NULL,
  sender VARCHAR(255) NOT NULL,
  subject VARCHAR(500) NOT NULL DEFAULT '',
  body_excerpt TEXT,
  source ENUM('manual','upload','mailhog') NOT NULL,
  message_id VARCHAR(255) NULL,
  classification ENUM('safe','suspicious','spoofed','malicious') NOT NULL,
  risk_score TINYINT UNSIGNED NOT NULL DEFAULT 0,
  issue_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  received_at DATETIME NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE KEY uq_scans_user_message (user_id, message_id),
  INDEX idx_scans_user_created (user_id, created_at),
  INDEX idx_scans_user_class (user_id, classification),
  INDEX idx_scans_sender (sender)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_results (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  scan_id INT UNSIGNED NOT NULL,
  category VARCHAR(50) NOT NULL,
  severity ENUM('info','low','medium','high') NOT NULL,
  message VARCHAR(1000) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_results_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_results_scan (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS url_analysis (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NULL,
  url VARCHAR(2048) NOT NULL,
  url_hash CHAR(64) NOT NULL,
  vt_analysis_id VARCHAR(255) NULL,
  status ENUM('completed','pending','error','rate_limited','timeout','unconfigured') NOT NULL,
  malicious INT UNSIGNED NOT NULL DEFAULT 0,
  suspicious INT UNSIGNED NOT NULL DEFAULT 0,
  harmless INT UNSIGNED NOT NULL DEFAULT 0,
  undetected INT UNSIGNED NOT NULL DEFAULT 0,
  reputation ENUM('malicious','suspicious','harmless','unknown') NOT NULL DEFAULT 'unknown',
  message VARCHAR(500) NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_url_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_url_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_url_user_created (user_id, created_at),
  INDEX idx_url_scan (scan_id),
  INDEX idx_url_hash (url_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS trusted (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  email_id VARCHAR(255) NOT NULL,
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_trusted_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE KEY uq_trusted_user_email (user_id, email_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS untrusted (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NULL,
  email_id VARCHAR(255) NOT NULL,
  suspicious_term VARCHAR(255) NOT NULL,
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_untrusted_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_untrusted_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_untrusted_scan (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS not_spoofed (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  email_id VARCHAR(255) NOT NULL,
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_notspoofed_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE KEY uq_notspoofed_user_email (user_id, email_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS spoofed (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NULL,
  mail VARCHAR(255) NOT NULL,
  matched_with VARCHAR(255) NULL,
  method ENUM('lookalike','levenshtein','legacy') NOT NULL DEFAULT 'legacy',
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_spoofed_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_spoofed_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_spoofed_scan (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS link_files (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NULL,
  email_id VARCHAR(255) NOT NULL,
  url TEXT NOT NULL,
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_links_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_links_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  INDEX idx_links_scan (scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_hash (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  scan_id INT UNSIGNED NULL,
  email_id VARCHAR(255) NOT NULL,
  email_hash CHAR(64) NOT NULL,
  time_received DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_hash_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_hash_scan FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE CASCADE,
  UNIQUE KEY uq_hash_user_value (user_id, email_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
