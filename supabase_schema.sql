-- ============================================================================
-- GBI KAIROS BENGKAYANG - LIRIK ENGINE DATABASE SYSTEM
-- SUPABASE POSTGRESQL SCHEMA & SECURITY POLICIES
-- ============================================================================

-- 1. Tabel Lagu
CREATE TABLE IF NOT EXISTS public.lagu (
  id_lagu TEXT PRIMARY KEY,
  tanggal_input TEXT NOT NULL DEFAULT '',
  judul_lagu TEXT NOT NULL,
  pencipta_artis TEXT NOT NULL DEFAULT '',
  kategori TEXT NOT NULL DEFAULT 'Praise',
  nada_dasar TEXT NOT NULL DEFAULT 'C',
  lirik_lagu TEXT NOT NULL DEFAULT '',
  song_map TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lagu_kategori ON public.lagu (kategori);
CREATE INDEX IF NOT EXISTS idx_lagu_judul ON public.lagu (judul_lagu);

-- 2. Tabel Playlist Ibadah
CREATE TABLE IF NOT EXISTS public.playlist (
  id_playlist TEXT PRIMARY KEY,
  nama_playlist TEXT NOT NULL,
  tanggal_ibadah TEXT NOT NULL,
  daftar_id_lagu JSONB NOT NULL DEFAULT '[]'::jsonb,
  wl_bertugas TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_playlist_tanggal ON public.playlist (tanggal_ibadah DESC);

-- 3. Tabel Riwayat Revisi Lirik
CREATE TABLE IF NOT EXISTS public.riwayat_revisi (
  id_log TEXT PRIMARY KEY,
  id_lagu TEXT NOT NULL REFERENCES public.lagu(id_lagu) ON DELETE CASCADE,
  tanggal_ubah TEXT NOT NULL DEFAULT '',
  lirik_sebelumnya TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_riwayat_id_lagu ON public.riwayat_revisi (id_lagu, created_at DESC);

-- 4. Tabel Users (Kompatibel dengan hash sha256: dan migrasi plain-text lama)
CREATE TABLE IF NOT EXISTS public.users (
  username TEXT PRIMARY KEY,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'operator', 'wl', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Tabel Pengaturan Sistem (Key-Value)
CREATE TABLE IF NOT EXISTS public.pengaturan (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);

-- ============================================================================
-- ROW LEVEL SECURITY (RLS)
-- Mengunci akses langsung dari publik/anon key browser.
-- Semua akses data dilakukan via Serverless API menggunakan SERVICE_ROLE_KEY.
-- ============================================================================
ALTER TABLE public.lagu ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.playlist ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.riwayat_revisi ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pengaturan ENABLE ROW LEVEL SECURITY;

-- Beri izin akses tabel khusus ke role server (service_role / sb_secret_)
-- Role publik (anon/authenticated) tetap terkunci tanpa izin akses langsung.
GRANT USAGE ON SCHEMA public TO service_role;
GRANT ALL PRIVILEGES ON TABLE
  public.lagu,
  public.playlist,
  public.riwayat_revisi,
  public.users,
  public.pengaturan
TO service_role;

-- ============================================================================
-- SEED AWAL (Idempoten - Aman dijalankan berulang kali)
-- ============================================================================
INSERT INTO public.users (username, password, role) VALUES
  ('admin', 'admin123', 'admin'),
  ('operator', 'operator123', 'operator'),
  ('wl', 'wl123', 'wl'),
  ('viewer', 'viewer123', 'viewer')
ON CONFLICT (username) DO NOTHING;

INSERT INTO public.pengaturan (key, value) VALUES
  ('NAMA_GEREJA_1', 'GBI KAIROS'),
  ('NAMA_GEREJA_2', 'BENGKAYANG'),
  ('SUB_TEXT', 'TIM MULTIMEDIA'),
  ('URL_LOGO', ''),
  ('DB_VERSION', '1'),
  ('RBAC_MATRIX', '{"canAddSong":{"admin":true,"operator":false,"wl":true,"viewer":false},"canEditSong":{"admin":true,"operator":false,"wl":true,"viewer":false},"canDeleteSong":{"admin":true,"operator":false,"wl":false,"viewer":false},"canAddPlaylist":{"admin":true,"operator":false,"wl":true,"viewer":false},"canEditPlaylist":{"admin":true,"operator":false,"wl":true,"viewer":false},"canDeletePlaylist":{"admin":true,"operator":false,"wl":false,"viewer":false},"canSaveSongMap":{"admin":true,"operator":false,"wl":true,"viewer":false},"canManageUsers":{"admin":true,"operator":false,"wl":false,"viewer":false},"canSystemSettings":{"admin":true,"operator":false,"wl":false,"viewer":false},"canManualSyncCache":{"admin":true,"operator":true,"wl":true,"viewer":false}}')
ON CONFLICT (key) DO NOTHING;
