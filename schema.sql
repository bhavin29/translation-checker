-- Translation Checker database (Cloudflare D1)
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  translator TEXT,
  src_lang TEXT,
  tgt_lang TEXT,
  pdf_name TEXT,
  trans_name TEXT,
  pdf_link TEXT,
  trans_link TEXT,
  pdf_from INTEGER,
  pdf_to INTEGER,
  book_start INTEGER,
  notes TEXT,
  align_mode TEXT,
  state TEXT,              -- uploading | running | stopped | done
  review TEXT,             -- To review | Fixing | Fixed | Approved
  pages_total INTEGER DEFAULT 0,
  pages_done INTEGER DEFAULT 0,
  pages_failed INTEGER DEFAULT 0,
  serious INTEGER DEFAULT 0,
  minor INTEGER DEFAULT 0,
  chk INTEGER DEFAULT 0,
  created_by TEXT,
  created_at INTEGER,
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS pages (
  job_id TEXT NOT NULL,
  pdf_page INTEGER NOT NULL,
  book_page INTEGER,
  text TEXT,
  before_text TEXT,
  after_text TEXT,
  approx INTEGER DEFAULT 0,
  marker_got INTEGER,
  marker_expected INTEGER,
  status TEXT,             -- pending | queued | done | error
  error TEXT,
  skip INTEGER DEFAULT 0,
  checked_at INTEGER,
  PRIMARY KEY (job_id, pdf_page)
);

-- Page images wait here until the page is checked, then they are deleted.
CREATE TABLE IF NOT EXISTS images (
  job_id TEXT NOT NULL,
  pdf_page INTEGER NOT NULL,
  part TEXT NOT NULL,      -- top | bottom
  data TEXT NOT NULL,      -- base64 JPEG
  PRIMARY KEY (job_id, pdf_page, part)
);

CREATE TABLE IF NOT EXISTS issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL,
  pdf_page INTEGER,
  book_page INTEGER,
  severity TEXT,           -- serious | minor | check
  type TEXT,
  source TEXT,
  current TEXT,
  suggested TEXT,
  note TEXT,
  fixed INTEGER DEFAULT 0,
  fixed_by TEXT,
  fixed_at INTEGER
);
CREATE INDEX IF NOT EXISTS issues_job ON issues (job_id, pdf_page);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_by TEXT,
  updated_at INTEGER
);
