/**
 * ============================================================================
 * GBI KAIROS BENGKAYANG - LIRIK ENGINE DATABASE SYSTEM
 * FILE: api/index.js (Vercel Serverless REST API backed by Supabase PostgreSQL)
 * ============================================================================
 */
const crypto = require('node:crypto');
const { createClient } = require('@supabase/supabase-js');

const DEFAULT_RBAC_MATRIX = {
  canAddSong: { admin: true, operator: false, wl: true, viewer: false },
  canEditSong: { admin: true, operator: false, wl: true, viewer: false },
  canDeleteSong: { admin: true, operator: false, wl: false, viewer: false },
  canAddPlaylist: { admin: true, operator: false, wl: true, viewer: false },
  canEditPlaylist: { admin: true, operator: false, wl: true, viewer: false },
  canDeletePlaylist: { admin: true, operator: false, wl: false, viewer: false },
  canSaveSongMap: { admin: true, operator: false, wl: true, viewer: false },
  canManageUsers: { admin: true, operator: false, wl: false, viewer: false },
  canSystemSettings: { admin: true, operator: false, wl: false, viewer: false },
  canManualSyncCache: { admin: true, operator: true, wl: true, viewer: false }
};

const PUBLIC_ACTIONS = new Set([
  'testConnection',
  'checkDataVersion',
  'getChurchSettings',
  'checkLogin',
  'loginViewerGuest'
]);

const VIEWER_ALLOWED_ACTIONS = new Set([
  'testConnection',
  'checkDataVersion',
  'getChurchSettings',
  'checkLogin',
  'loginViewerGuest',
  'getRbacMatrix',
  'getLaguPaged',
  'getAllSongsForExport'
]);

function getSupabase() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) {
    throw new Error('Konfigurasi SUPABASE_URL atau SUPABASE_SERVICE_ROLE_KEY belum diatur di Environment Variables.');
  }
  return createClient(url, key, { auth: { persistSession: false } });
}

function getSessionSecret() {
  return process.env.API_SESSION_SECRET || process.env.SUPABASE_SERVICE_ROLE_KEY || 'fallback-dev-secret';
}

function signSessionToken(username, role) {
  const payload = {
    user: username,
    role: String(role || 'viewer').toLowerCase(),
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000 // 30 hari
  };
  const dataB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(dataB64).digest('base64url');
  return `${dataB64}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [dataB64, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', getSessionSecret()).update(dataB64).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(dataB64, 'base64url').toString('utf8'));
    if (!parsed || !parsed.user || !parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function formatJakartaDate(date = new Date(), mode = 'dd/MM/yyyy') {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jakarta',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  }).formatToParts(date);

  const map = {};
  for (const p of parts) {
    map[p.type] = p.value;
  }
  if (mode === 'yyyy-MM-dd') return `${map.year}-${map.month}-${map.day}`;
  if (mode === 'dd/MM/yyyy HH:mm:ss') return `${map.day}/${map.month}/${map.year} ${map.hour}:${map.minute}:${map.second}`;
  return `${map.day}/${map.month}/${map.year}`;
}

function hashPassword(rawPassword) {
  const text = String(rawPassword || '');
  if (text.startsWith('sha256:') && text.length === 71) return text;
  const hex = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  return `sha256:${hex}`;
}

function verifyPassword(inputPass, storedPass) {
  const cleanStored = String(storedPass || '').trim();
  const cleanInput = String(inputPass || '').trim();
  if (!cleanStored || !cleanInput) return { valid: false, needsUpgrade: false };
  if (cleanStored.startsWith('sha256:') && cleanStored.length === 71) {
    return { valid: hashPassword(cleanInput) === cleanStored, needsUpgrade: false };
  }
  return { valid: cleanInput === cleanStored, needsUpgrade: true };
}

function calculateSimilarityScore(str1, str2) {
  if (!str1 || !str2) return 0;
  const s1 = String(str1).toLowerCase().replace(/[^a-z0-9]/g, '');
  const s2 = String(str2).toLowerCase().replace(/[^a-z0-9]/g, '');
  if (s1 === s2) return 100;
  if (!s1.length || !s2.length) return 0;

  const getBigrams = (text) => {
    const bigrams = [];
    for (let i = 0; i < text.length - 1; i++) bigrams.push(text.substring(i, i + 2));
    return bigrams;
  };
  const bg1 = getBigrams(s1);
  const bg2 = getBigrams(s2);
  if (!bg1.length || !bg2.length) return 0;

  let intersection = 0;
  const bg2Copy = bg2.slice();
  for (let i = 0; i < bg1.length; i++) {
    const idx = bg2Copy.indexOf(bg1[i]);
    if (idx > -1) {
      intersection++;
      bg2Copy.splice(idx, 1);
    }
  }
  return Math.round(((2.0 * intersection) / (bg1.length + bg2.length)) * 100);
}

function mapSongRow(row) {
  return {
    id: row.id_lagu || '',
    tanggal: row.tanggal_input || '',
    judul: row.judul_lagu || '',
    artis: row.pencipta_artis || '',
    kategori: row.kategori || '',
    nadaDasar: row.nada_dasar || '',
    lirik: row.lirik_lagu || '',
    songMap: row.song_map || ''
  };
}

async function getDbVersion(supabase) {
  const { data } = await supabase.from('pengaturan').select('value').eq('key', 'DB_VERSION').maybeSingle();
  return parseInt((data && data.value) || '1', 10) || 1;
}

async function incrementDbVersion(supabase) {
  const current = await getDbVersion(supabase);
  const nextVer = current + 1;
  await supabase.from('pengaturan').upsert({ key: 'DB_VERSION', value: String(nextVer) }, { onConflict: 'key' });
  return nextVer;
}

async function getRbacMatrix(supabase) {
  const { data } = await supabase.from('pengaturan').select('value').eq('key', 'RBAC_MATRIX').maybeSingle();
  if (data && data.value) {
    try {
      const parsed = JSON.parse(data.value);
      const merged = { ...DEFAULT_RBAC_MATRIX };
      Object.keys(DEFAULT_RBAC_MATRIX).forEach((k) => {
        merged[k] = parsed[k] || DEFAULT_RBAC_MATRIX[k];
      });
      return merged;
    } catch {
      return DEFAULT_RBAC_MATRIX;
    }
  }
  return DEFAULT_RBAC_MATRIX;
}

function hasRbacPermission(matrix, role, key) {
  const cleanRole = String(role || 'viewer').toLowerCase();
  if (cleanRole === 'admin' && key === 'canSystemSettings') return true;
  return Boolean(matrix && matrix[key] && matrix[key][cleanRole] === true);
}

async function getChurchSettings(supabase) {
  const { data } = await supabase
    .from('pengaturan')
    .select('key, value')
    .in('key', ['NAMA_GEREJA_1', 'NAMA_GEREJA_2', 'SUB_TEXT', 'URL_LOGO']);

  const settings = {
    namaGereja1: 'GBI KAIROS',
    namaGereja2: 'BENGKAYANG',
    subText: 'TIM MULTIMEDIA',
    urlLogo: ''
  };

  (data || []).forEach((row) => {
    if (row.key === 'NAMA_GEREJA_1') settings.namaGereja1 = row.value || '';
    if (row.key === 'NAMA_GEREJA_2') settings.namaGereja2 = row.value || '';
    if (row.key === 'SUB_TEXT') settings.subText = row.value || '';
    if (row.key === 'URL_LOGO') settings.urlLogo = row.value || '';
  });
  return settings;
}

async function saveChurchSettings(supabase, payload) {
  const settingsMap = {
    NAMA_GEREJA_1: payload.namaGereja1 || 'GBI KAIROS',
    NAMA_GEREJA_2: payload.namaGereja2 || 'BENGKAYANG',
    SUB_TEXT: payload.subText || 'TIM MULTIMEDIA',
    URL_LOGO: payload.urlLogo || ''
  };
  const rows = Object.keys(settingsMap).map((key) => ({ key, value: settingsMap[key] }));
  const { error } = await supabase.from('pengaturan').upsert(rows, { onConflict: 'key' });
  if (error) throw new Error(`Gagal menyimpan pengaturan gereja: ${error.message}`);
  const dbVersion = await incrementDbVersion(supabase);
  return { success: true, message: 'Pengaturan identitas gereja & logo berhasil disimpan!', settings: settingsMap, dbVersion };
}

async function checkLogin(supabase, username, password) {
  const cleanUser = String(username || '').trim();
  const cleanPass = String(password || '').trim();
  if (!cleanUser || !cleanPass) return { success: false, message: 'Salah Password' };

  const { data: userRow, error } = await supabase
    .from('users')
    .select('username, password, role')
    .eq('username', cleanUser)
    .maybeSingle();

  if (error || !userRow) return { success: false, message: 'Salah Password' };

  const authResult = verifyPassword(cleanPass, userRow.password);
  if (!authResult.valid) return { success: false, message: 'Salah Password' };

  if (authResult.needsUpgrade) {
    await supabase.from('users').update({ password: hashPassword(cleanPass) }).eq('username', userRow.username);
  }

  const role = String(userRow.role || 'viewer').trim().toLowerCase();
  const rbacMatrix = await getRbacMatrix(supabase);
  const token = signSessionToken(userRow.username, role);

  return {
    success: true,
    message: 'Login berhasil!',
    user: userRow.username,
    role,
    rbacMatrix,
    token
  };
}

async function getLaguPaged(supabase, page, limit, search, category) {
  const { data, error } = await supabase
    .from('lagu')
    .select('id_lagu, tanggal_input, judul_lagu, pencipta_artis, kategori, nada_dasar, lirik_lagu, song_map')
    .order('id_lagu', { ascending: false });

  if (error) throw new Error(`Gagal mengambil data lagu: ${error.message}`);

  let filtered = (data || []).map(mapSongRow).filter((s) => s.id !== '');
  if (category && category !== 'All') {
    filtered = filtered.filter((s) => s.kategori === category);
  }
  if (search && search.trim() !== '') {
    const q = search.toLowerCase().trim();
    filtered = filtered.filter((s) =>
      s.judul.toLowerCase().includes(q) ||
      s.artis.toLowerCase().includes(q) ||
      s.id.toLowerCase().includes(q) ||
      s.lirik.toLowerCase().includes(q)
    );
  }

  const total = filtered.length;
  const totalPages = Math.ceil(total / limit) || 1;
  const startIndex = (page - 1) * limit;
  const items = filtered.slice(startIndex, startIndex + limit);
  const dbVersion = await getDbVersion(supabase);

  return { items, total, totalPages, currentPage: page, dbVersion };
}

async function saveLagu(supabase, payload) {
  const timestamp = formatJakartaDate(new Date(), 'dd/MM/yyyy');
  const newJudul = String(payload.judul || '').trim();
  const newArtis = String(payload.artis || '').trim();
  const newLirik = String(payload.lirik || '').trim();

  const { data: allSongs, error: fetchErr } = await supabase
    .from('lagu')
    .select('id_lagu, tanggal_input, judul_lagu, pencipta_artis, kategori, nada_dasar, lirik_lagu, song_map');
  if (fetchErr) throw new Error(fetchErr.message);

  for (const ex of (allSongs || [])) {
    if (payload.id && ex.id_lagu === payload.id) continue;
    const scoreJudul = calculateSimilarityScore(newJudul, ex.judul_lagu);
    const scoreArtis = calculateSimilarityScore(newArtis, ex.pencipta_artis);
    const scoreLirik = calculateSimilarityScore(newLirik, ex.lirik_lagu);

    const isExactTitleArtistMatch = (scoreJudul === 100 && scoreArtis === 100) || (scoreJudul >= 95 && scoreArtis >= 90);
    const isExactLyricMatch = scoreLirik >= 92;
    const isHighCombinedMatch = scoreJudul >= 85 && scoreLirik >= 85;

    if (isExactTitleArtistMatch || isExactLyricMatch || isHighCombinedMatch) {
      const highestScore = Math.max(scoreJudul, scoreArtis, scoreLirik);
      const matchType = (isExactTitleArtistMatch || (scoreJudul >= 90 && scoreArtis >= 85)) ? 'Judul & Artis' : 'Lirik Lagu';
      throw new Error(`DUPLIKAT TERDETEKSI (${highestScore}% kemiripan ${matchType}): Lagu '${ex.judul_lagu}' (${ex.pencipta_artis}) sudah terdaftar di database [ID: ${ex.id_lagu}].`);
    }
  }

  if (payload.id) {
    const existing = (allSongs || []).find((s) => s.id_lagu === payload.id);
    if (!existing) throw new Error('ID Lagu tidak ditemukan untuk proses update.');

    if (existing.lirik_lagu !== payload.lirik) {
      const logTimestamp = formatJakartaDate(new Date(), 'dd/MM/yyyy HH:mm:ss');
      const logId = `LOG-${crypto.randomUUID().substring(0, 8).toUpperCase()}`;
      await supabase.from('riwayat_revisi').insert({
        id_log: logId,
        id_lagu: payload.id,
        tanggal_ubah: logTimestamp,
        lirik_sebelumnya: existing.lirik_lagu || ''
      });
    }

    const updatedRow = {
      judul_lagu: payload.judul,
      pencipta_artis: payload.artis,
      kategori: payload.kategori,
      nada_dasar: payload.nadaDasar,
      lirik_lagu: payload.lirik,
      song_map: payload.songMap || existing.song_map || '',
      updated_at: new Date().toISOString()
    };
    const { error: updErr } = await supabase.from('lagu').update(updatedRow).eq('id_lagu', payload.id);
    if (updErr) throw new Error(updErr.message);

    const dbVersion = await incrementDbVersion(supabase);
    return {
      success: true,
      message: `Lagu '${payload.judul}' berhasil diperbarui!`,
      song: {
        id: payload.id,
        tanggal: existing.tanggal_input || timestamp,
        judul: payload.judul,
        artis: payload.artis,
        kategori: payload.kategori,
        nadaDasar: payload.nadaDasar,
        lirik: payload.lirik,
        songMap: updatedRow.song_map
      },
      dbVersion
    };
  }

  let maxNum = 0;
  for (const r of (allSongs || [])) {
    const parts = String(r.id_lagu || '').split('-');
    const num = parts.length > 1 ? parseInt(parts[1], 10) || 0 : 0;
    if (num > maxNum) maxNum = num;
  }

  let formattedId = '';
  for (let attempt = 0; attempt < 5; attempt++) {
    formattedId = `SNG-${String(maxNum + 1 + attempt).padStart(4, '0')}`;
    const { error: insErr } = await supabase.from('lagu').insert({
      id_lagu: formattedId,
      tanggal_input: timestamp,
      judul_lagu: payload.judul,
      pencipta_artis: payload.artis,
      kategori: payload.kategori,
      nada_dasar: payload.nadaDasar,
      lirik_lagu: payload.lirik,
      song_map: payload.songMap || ''
    });
    if (!insErr) break;
    if (attempt === 4) throw new Error(insErr.message);
  }

  const dbVersion = await incrementDbVersion(supabase);
  return {
    success: true,
    message: `Lagu baru '${payload.judul}' sukses ditambahkan!`,
    song: {
      id: formattedId,
      tanggal: timestamp,
      judul: payload.judul,
      artis: payload.artis,
      kategori: payload.kategori,
      nadaDasar: payload.nadaDasar,
      lirik: payload.lirik,
      songMap: payload.songMap || ''
    },
    dbVersion
  };
}

async function getPlaylists(supabase) {
  const [{ data: plRows, error: plErr }, { data: songRows, error: songErr }] = await Promise.all([
    supabase.from('playlist').select('id_playlist, nama_playlist, tanggal_ibadah, daftar_id_lagu, wl_bertugas'),
    supabase.from('lagu').select('id_lagu, tanggal_input, judul_lagu, pencipta_artis, kategori, nada_dasar, lirik_lagu, song_map')
  ]);
  if (plErr) throw new Error(`Gagal memuat playlist: ${plErr.message}`);
  if (songErr) throw new Error(`Gagal memuat lagu playlist: ${songErr.message}`);

  const songsMap = {};
  (songRows || []).forEach((r) => {
    songsMap[r.id_lagu] = mapSongRow(r);
  });

  const playlists = (plRows || []).map((row) => {
    let parsedItems = [];
    if (Array.isArray(row.daftar_id_lagu)) {
      parsedItems = row.daftar_id_lagu;
    } else if (typeof row.daftar_id_lagu === 'string' && row.daftar_id_lagu.trim().startsWith('[')) {
      try { parsedItems = JSON.parse(row.daftar_id_lagu); } catch { parsedItems = []; }
    }

    const detailLagu = [];
    const daftarId = [];
    parsedItems.forEach((item) => {
      const songId = typeof item === 'object' ? item.id : item;
      const ytUrl = typeof item === 'object' ? (item.yt || '') : '';
      daftarId.push(songId);
      if (songsMap[songId]) detailLagu.push({ ...songsMap[songId], ytUrl });
    });

    return {
      id: row.id_playlist,
      nama: row.nama_playlist,
      tanggal: row.tanggal_ibadah,
      daftarId,
      daftarLagu: parsedItems,
      detailLagu,
      wlBertugas: row.wl_bertugas || ''
    };
  });

  playlists.sort((a, b) => new Date(b.tanggal) - new Date(a.tanggal));
  return playlists;
}

async function savePlaylist(supabase, payload) {
  let daftarSave = [];
  if (Array.isArray(payload.daftarLagu)) {
    daftarSave = payload.daftarLagu;
  } else if (Array.isArray(payload.daftarId)) {
    daftarSave = payload.daftarId.map((item) => (typeof item === 'object' ? item : { id: item, yt: '' }));
  }

  let playlistId = payload.id;
  if (playlistId) {
    const { data: existing } = await supabase.from('playlist').select('id_playlist').eq('id_playlist', playlistId).maybeSingle();
    if (!existing) throw new Error('ID Playlist tidak ditemukan.');

    const { error } = await supabase.from('playlist').update({
      nama_playlist: payload.nama,
      tanggal_ibadah: payload.tanggal,
      daftar_id_lagu: daftarSave,
      wl_bertugas: payload.wlBertugas || '',
      updated_at: new Date().toISOString()
    }).eq('id_playlist', playlistId);
    if (error) throw new Error(error.message);
  } else {
    const { data: existingIds } = await supabase.from('playlist').select('id_playlist');
    let maxNum = 0;
    (existingIds || []).forEach((r) => {
      const parts = String(r.id_playlist || '').split('-');
      const num = parts.length > 1 ? parseInt(parts[1], 10) || 0 : 0;
      if (num > maxNum) maxNum = num;
    });
    for (let attempt = 0; attempt < 5; attempt++) {
      playlistId = `PL-${String(maxNum + 1 + attempt).padStart(4, '0')}`;
      const { error } = await supabase.from('playlist').insert({
        id_playlist: playlistId,
        nama_playlist: payload.nama,
        tanggal_ibadah: payload.tanggal,
        daftar_id_lagu: daftarSave,
        wl_bertugas: payload.wlBertugas || ''
      });
      if (!error) break;
      if (attempt === 4) throw new Error(error.message);
    }
  }

  const dbVersion = await incrementDbVersion(supabase);
  const allPlaylists = await getPlaylists(supabase);
  const savedPlaylist = allPlaylists.find((p) => p.id === playlistId);

  return {
    success: true,
    message: payload.id ? 'Jadwal playlist berhasil disimpan!' : 'Playlist baru sukses dibuat!',
    playlist: savedPlaylist,
    dbVersion
  };
}

async function getDashboardAnalytics(supabase) {
  const [{ data: songsData }, { data: playlistsData }, { count: totalRevisions }] = await Promise.all([
    supabase.from('lagu').select('id_lagu, judul_lagu, pencipta_artis, kategori, song_map'),
    supabase.from('playlist').select('id_playlist, nama_playlist, tanggal_ibadah, daftar_id_lagu, wl_bertugas'),
    supabase.from('riwayat_revisi').select('*', { count: 'exact', head: true })
  ]);

  const songs = songsData || [];
  const playlists = playlistsData || [];
  const todayStr = formatJakartaDate(new Date(), 'yyyy-MM-dd');

  const parsedPlaylists = playlists.map((row) => {
    const arr = Array.isArray(row.daftar_id_lagu) ? row.daftar_id_lagu : [];
    const ids = arr.map((item) => (typeof item === 'object' ? item.id : item)).filter(Boolean);
    return { id: row.id_playlist, nama: row.nama_playlist, tanggal: row.tanggal_ibadah, daftarId: ids, wl: row.wl_bertugas || '' };
  });

  const upcoming = parsedPlaylists.filter((pl) => pl.tanggal >= todayStr).sort((a, b) => new Date(a.tanggal) - new Date(b.tanggal));
  let laguSiapMingguIni = 0;
  let playlistTerdekatNama = 'Tidak ada jadwal terdekat';

  const formatTgl = (tgl) => {
    const parts = String(tgl || '').split('-');
    return parts.length === 3 ? `${parts[2]}/${parts[1]}/${parts[0]}` : tgl;
  };

  if (upcoming.length > 0) {
    laguSiapMingguIni = upcoming[0].daftarId.length;
    playlistTerdekatNama = `${upcoming[0].nama} (${formatTgl(upcoming[0].tanggal)})`;
  } else if (parsedPlaylists.length > 0) {
    const latest = [...parsedPlaylists].sort((a, b) => new Date(b.tanggal) - new Date(a.tanggal));
    laguSiapMingguIni = latest[0].daftarId.length;
    playlistTerdekatNama = `Terakhir: ${latest[0].nama} (${formatTgl(latest[0].tanggal)})`;
  }

  const songCountMap = {};
  const playedSongIds = new Set();
  parsedPlaylists.forEach((pl) => {
    pl.daftarId.forEach((id) => {
      songCountMap[id] = (songCountMap[id] || 0) + 1;
      playedSongIds.add(id);
    });
  });

  const songDetailsMap = {};
  songs.forEach((r) => {
    songDetailsMap[r.id_lagu] = { judul: r.judul_lagu, artis: r.pencipta_artis, kategori: r.kategori };
  });

  const topSongs = Object.keys(songCountMap)
    .map((id) => {
      const info = songDetailsMap[id] || { judul: 'Judul Dihapus', artis: 'Unknown' };
      return { id, judul: info.judul, artis: info.artis, usage: songCountMap[id] };
    })
    .sort((a, b) => b.usage - a.usage);

  let songsWithMap = 0;
  songs.forEach((r) => {
    const mapStr = String(r.song_map || '').trim();
    if (mapStr) {
      try {
        const arr = JSON.parse(mapStr);
        if (Array.isArray(arr) && arr.length > 0) songsWithMap++;
        else if (arr && arr.sequence && arr.sequence.length > 0) songsWithMap++;
      } catch {}
    }
  });

  const unplayedSongs = songs
    .filter((r) => !playedSongIds.has(r.id_lagu))
    .map((r) => ({ id: r.id_lagu, judul: r.judul_lagu, artis: r.pencipta_artis, kategori: r.kategori }));

  const wlCountMap = {};
  parsedPlaylists.forEach((pl) => {
    const wl = pl.wl.trim();
    if (wl) wlCountMap[wl] = (wlCountMap[wl] || 0) + 1;
  });
  const wlStats = Object.keys(wlCountMap)
    .map((nama) => ({ nama, frekuensi: wlCountMap[nama] }))
    .sort((a, b) => b.frekuensi - a.frekuensi);

  return {
    totalLagu: songs.length,
    totalPlaylist: playlists.length,
    laguSiapMingguIni,
    playlistTerdekatNama,
    songsWithMap,
    totalRevisions: totalRevisions || 0,
    topSongs: topSongs.slice(0, 5),
    unplayedSongs: unplayedSongs.slice(0, 10),
    wlStats
  };
}

async function handleAction(action, params, postData, sessionUser) {
  const supabase = getSupabase();

  if (!PUBLIC_ACTIONS.has(action)) {
    if (!sessionUser) {
      const err = new Error('Sesi tidak valid atau telah berakhir. Silakan login kembali.');
      err.statusCode = 401;
      err.authRequired = true;
      throw err;
    }

    if (sessionUser.role === 'viewer' && !VIEWER_ALLOWED_ACTIONS.has(action)) {
      const err = new Error('Mode Viewer hanya diizinkan mengakses Katalog Lagu dan Ekspor PDF.');
      err.statusCode = 403;
      throw err;
    }

    const matrix = await getRbacMatrix(supabase);
    const checkPerm = (key) => {
      if (!hasRbacPermission(matrix, sessionUser.role, key)) {
        const err = new Error(`Akses ditolak: Role '${sessionUser.role}' tidak memiliki izin '${key}'.`);
        err.statusCode = 403;
        throw err;
      }
    };

    if (action === 'saveLagu') checkPerm((postData || params).id ? 'canEditSong' : 'canAddSong');
    if (action === 'deleteLagu') checkPerm('canDeleteSong');
    if (action === 'saveSongMap') checkPerm('canSaveSongMap');
    if (action === 'restoreRevision') checkPerm('canEditSong');
    if (action === 'savePlaylist') checkPerm((postData || params).id ? 'canEditPlaylist' : 'canAddPlaylist');
    if (action === 'deletePlaylist') checkPerm('canDeletePlaylist');
    if (action === 'getUsers' || action === 'saveUser' || action === 'deleteUser') checkPerm('canManageUsers');
    if (['saveChurchSettings', 'autoFormatDatabase', 'clearAllRevisions', 'exportFullDatabase', 'restoreDatabaseFromBackup'].includes(action)) {
      checkPerm('canSystemSettings');
    }
    if (action === 'saveRbacMatrix') {
      const ok = hasRbacPermission(matrix, sessionUser.role, 'canManageUsers') ||
                 hasRbacPermission(matrix, sessionUser.role, 'canSystemSettings') ||
                 sessionUser.role === 'admin';
      if (!ok) {
        const err = new Error('Akses ditolak untuk mengubah Matriks RBAC.');
        err.statusCode = 403;
        throw err;
      }
    }
  }

  switch (action) {
    case 'testConnection':
      return {
        success: true,
        message: 'Koneksi Backend Vercel + Supabase Berhasil Terhubung!',
        timestamp: Date.now(),
        dbVersion: await getDbVersion(supabase)
      };

    case 'checkDataVersion':
      return { version: await getDbVersion(supabase), timestamp: Date.now() };

    case 'checkLogin': {
      const p = postData || params;
      return await checkLogin(supabase, p.username, p.password);
    }

    case 'loginViewerGuest': {
      const rbacMatrix = await getRbacMatrix(supabase);
      const token = signSessionToken('Tamu Katalog', 'viewer');
      return {
        success: true,
        message: 'Masuk sebagai Viewer Katalog!',
        user: 'Tamu Katalog',
        role: 'viewer',
        rbacMatrix,
        token
      };
    }

    case 'getChurchSettings':
      return await getChurchSettings(supabase);

    case 'saveChurchSettings':
      return await saveChurchSettings(supabase, postData || params);

    case 'getRbacMatrix':
      return await getRbacMatrix(supabase);

    case 'saveRbacMatrix': {
      const matrixBody = (postData && postData.matrix) ? postData.matrix : (postData || params);
      const sanitizedMatrix = {};
      Object.keys(DEFAULT_RBAC_MATRIX).forEach((k) => {
        const src = (matrixBody && matrixBody[k]) ? matrixBody[k] : DEFAULT_RBAC_MATRIX[k];
        sanitizedMatrix[k] = {
          admin: k === 'canSystemSettings' ? true : Boolean(src.admin),
          operator: Boolean(src.operator),
          wl: Boolean(src.wl),
          viewer: false
        };
      });
      const { error } = await supabase.from('pengaturan').upsert({ key: 'RBAC_MATRIX', value: JSON.stringify(sanitizedMatrix) }, { onConflict: 'key' });
      if (error) throw new Error(error.message);
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Matriks Hak Akses (RBAC Matrix) berhasil disimpan!', rbacMatrix: sanitizedMatrix, dbVersion };
    }

    case 'getUsers': {
      const { data, error } = await supabase.from('users').select('username, role').order('username');
      if (error) throw new Error(error.message);
      return (data || []).map((u) => ({ username: u.username, role: String(u.role || 'viewer').toLowerCase() }));
    }

    case 'saveUser': {
      const p = postData || params;
      const origUser = String(p.originalUsername || '').trim();
      const cleanUser = String(p.username || '').trim();
      const cleanPass = String(p.password || '').trim();
      const cleanRole = String(p.role || 'viewer').trim().toLowerCase();

      if (!cleanUser) throw new Error('Username wajib diisi.');

      if (origUser) {
        const { data: existing, error: findErr } = await supabase
          .from('users')
          .select('username, password, role')
          .ilike('username', origUser)
          .maybeSingle();
        if (findErr) throw new Error(findErr.message);
        if (!existing) throw new Error('Pengguna asal tidak ditemukan.');

        const isMasterAdmin = existing.username.toLowerCase() === 'admin';
        const finalUsername = isMasterAdmin ? existing.username : cleanUser;
        const finalRole = isMasterAdmin ? 'admin' : cleanRole;
        const finalPassword = cleanPass ? hashPassword(cleanPass) : existing.password;

        if (!isMasterAdmin && finalUsername.toLowerCase() !== existing.username.toLowerCase()) {
          const { data: conflict } = await supabase
            .from('users')
            .select('username')
            .ilike('username', finalUsername)
            .maybeSingle();
          if (conflict) throw new Error(`Username '${finalUsername}' sudah digunakan akun lain.`);
        }

        const { error: updErr } = await supabase
          .from('users')
          .update({
            username: finalUsername,
            password: finalPassword,
            role: finalRole
          })
          .eq('username', existing.username);
        if (updErr) throw new Error(updErr.message);

        const dbVersion = await incrementDbVersion(supabase);
        return {
          success: true,
          message: `Pengguna '${finalUsername}' berhasil diperbarui!`,
          user: { username: finalUsername, role: finalRole },
          dbVersion
        };
      }

      if (!cleanPass) throw new Error('Username dan Password wajib diisi.');

      const { data: duplicate } = await supabase.from('users').select('username').ilike('username', cleanUser).maybeSingle();
      if (duplicate) {
        throw new Error(`Username '${duplicate.username}' sudah terdaftar. Gunakan tombol Edit untuk mengubah akun.`);
      }

      const { error: insErr } = await supabase.from('users').insert({
        username: cleanUser,
        password: hashPassword(cleanPass),
        role: cleanRole
      });
      if (insErr) throw new Error(insErr.message);

      const dbVersion = await incrementDbVersion(supabase);
      return {
        success: true,
        message: `Pengguna baru '${cleanUser}' sukses ditambahkan!`,
        user: { username: cleanUser, role: cleanRole },
        dbVersion
      };
    }

    case 'deleteUser': {
      const uname = String((postData && postData.username) || params.username || '').trim();
      if (uname.toLowerCase() === 'admin') throw new Error("Pengguna master 'admin' tidak boleh dihapus!");
      const { data: deleted, error } = await supabase.from('users').delete().ilike('username', uname).select('username');
      if (error) throw new Error(error.message);
      if (!deleted || deleted.length === 0) throw new Error('Pengguna tidak ditemukan.');
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Pengguna berhasil dihapus!', username: uname, dbVersion };
    }

    case 'getLaguPaged':
      return await getLaguPaged(
        supabase,
        parseInt(params.page || '1', 10),
        parseInt(params.limit || '15', 10),
        params.search || '',
        params.category || 'All'
      );

    case 'getAllSongsForExport': {
      const { data, error } = await supabase
        .from('lagu')
        .select('id_lagu, tanggal_input, judul_lagu, pencipta_artis, kategori, nada_dasar, lirik_lagu, song_map')
        .order('id_lagu', { ascending: true });
      if (error) throw new Error(error.message);
      return (data || []).map(mapSongRow);
    }

    case 'saveLagu':
      return await saveLagu(supabase, postData || params);

    case 'deleteLagu': {
      const id = (postData && postData.id) || params.id;
      const { data: deleted, error } = await supabase.from('lagu').delete().eq('id_lagu', id).select('id_lagu');
      if (error) throw new Error(error.message);
      if (!deleted || deleted.length === 0) throw new Error('Lagu tidak ditemukan.');
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Lagu berhasil dihapus dari sistem.', songId: id, dbVersion };
    }

    case 'saveSongMap': {
      const p = postData || params;
      const { data: updated, error } = await supabase
        .from('lagu')
        .update({ song_map: p.mapJson || '', updated_at: new Date().toISOString() })
        .eq('id_lagu', p.idLagu)
        .select('id_lagu');
      if (error) throw new Error(error.message);
      if (!updated || updated.length === 0) throw new Error('ID Lagu tidak ditemukan.');
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Peta Lagu (Song Map) berhasil disimpan!', idLagu: p.idLagu, songMap: p.mapJson, dbVersion };
    }

    case 'getRevisions': {
      const { data, error } = await supabase
        .from('riwayat_revisi')
        .select('id_log, id_lagu, tanggal_ubah, lirik_sebelumnya')
        .eq('id_lagu', params.idLagu || '')
        .order('created_at', { ascending: false });
      if (error) throw new Error(error.message);
      return (data || []).map((r) => ({
        idLog: r.id_log,
        idLagu: r.id_lagu,
        tanggalUbah: r.tanggal_ubah,
        lirikSebelumnya: r.lirik_sebelumnya
      }));
    }

    case 'restoreRevision': {
      const p = postData || params;
      const [{ data: rev }, { data: song }] = await Promise.all([
        supabase.from('riwayat_revisi').select('*').eq('id_log', p.idLog).maybeSingle(),
        supabase.from('lagu').select('*').eq('id_lagu', p.idLagu).maybeSingle()
      ]);
      if (!rev) throw new Error('Log cadangan revisi tidak ditemukan.');
      if (!song) throw new Error('Data lagu utama tidak ditemukan untuk direstore.');

      const timestamp = formatJakartaDate(new Date(), 'dd/MM/yyyy HH:mm:ss');
      const newLogId = `LOG-${crypto.randomUUID().substring(0, 8).toUpperCase()}`;

      await supabase.from('riwayat_revisi').insert({
        id_log: newLogId,
        id_lagu: p.idLagu,
        tanggal_ubah: timestamp,
        lirik_sebelumnya: song.lirik_lagu || ''
      });
      await supabase.from('lagu').update({ lirik_lagu: rev.lirik_sebelumnya, updated_at: new Date().toISOString() }).eq('id_lagu', p.idLagu);
      await supabase.from('riwayat_revisi').delete().eq('id_log', p.idLog);

      const dbVersion = await incrementDbVersion(supabase);
      return {
        success: true,
        message: 'Lirik lagu berhasil dipulihkan ke versi cadangan!',
        song: { ...mapSongRow(song), lirik: rev.lirik_sebelumnya },
        dbVersion
      };
    }

    case 'getPlaylists':
      return await getPlaylists(supabase);

    case 'savePlaylist':
      return await savePlaylist(supabase, postData || params);

    case 'deletePlaylist': {
      const id = (postData && postData.id) || params.id;
      const { data: deleted, error } = await supabase.from('playlist').delete().eq('id_playlist', id).select('id_playlist');
      if (error) throw new Error(error.message);
      if (!deleted || deleted.length === 0) throw new Error('Data playlist tidak ditemukan.');
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Jadwal playlist berhasil dihapus!', playlistId: id, dbVersion };
    }

    case 'getDashboardAnalytics':
      return await getDashboardAnalytics(supabase);

    case 'autoFormatDatabase': {
      const { data: songs, error } = await supabase.from('lagu').select('id_lagu, lirik_lagu');
      if (error) throw new Error(error.message);
      if (!songs || songs.length === 0) return { success: true, message: 'Tidak ada data lagu untuk diformat.' };

      const keywords = ['verse', 'chorus', 'reff', 'bridge', 'intro', 'outro', 'coda', 'pre-chorus', 'prechorus', 'ending', 'opening', 'interlude', 'overtune', 'modulasi'];
      let updatedCount = 0;

      for (const s of songs) {
        const lines = String(s.lirik_lagu || '').split('\n');
        let changed = false;
        for (let j = 0; j < lines.length; j++) {
          const line = lines[j].trim();
          if (line !== '' && !line.startsWith('[') && !line.endsWith(']')) {
            const cleanLine = line.toLowerCase();
            const matched = keywords.find((kw) => cleanLine === kw || cleanLine.startsWith(`${kw} `) || cleanLine.startsWith(`${kw}a`) || cleanLine.startsWith(`${kw}b`));
            if (matched && line.split(/\s+/).length <= 3) {
              lines[j] = `[${line}]`;
              changed = true;
            }
          }
        }
        if (changed) {
          await supabase.from('lagu').update({ lirik_lagu: lines.join('\n'), updated_at: new Date().toISOString() }).eq('id_lagu', s.id_lagu);
          updatedCount++;
        }
      }

      if (updatedCount > 0) await incrementDbVersion(supabase);
      return { success: true, message: `Sukses! Berhasil merapikan format lirik pada ${updatedCount} lagu.` };
    }

    case 'clearAllRevisions': {
      const { error } = await supabase.from('riwayat_revisi').delete().neq('id_log', '');
      if (error) throw new Error(error.message);
      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Seluruh riwayat log revisi berhasil dihapus!', dbVersion };
    }

    case 'exportFullDatabase': {
      const [{ data: songRows }, playlists, settings, rbacMatrix, { data: userRows }] = await Promise.all([
        supabase.from('lagu').select('id_lagu, tanggal_input, judul_lagu, pencipta_artis, kategori, nada_dasar, lirik_lagu, song_map').order('id_lagu'),
        getPlaylists(supabase),
        getChurchSettings(supabase),
        getRbacMatrix(supabase),
        supabase.from('users').select('username, password, role').order('username')
      ]);

      return {
        success: true,
        exportTime: formatJakartaDate(new Date(), 'dd/MM/yyyy HH:mm:ss'),
        data: {
          songs: (songRows || []).map(mapSongRow),
          playlists,
          settings,
          rbacMatrix,
          users: userRows || []
        }
      };
    }

    case 'restoreDatabaseFromBackup': {
      const payload = postData || params;
      if (!payload || !payload.data || typeof payload.data !== 'object') {
        return { success: false, message: 'Format file backup JSON tidak valid.' };
      }
      const data = payload.data;

      if (Array.isArray(data.songs)) {
        await supabase.from('lagu').delete().neq('id_lagu', '');
        if (data.songs.length > 0) {
          const songRows = data.songs.map((s) => ({
            id_lagu: String(s.id || '').trim(),
            tanggal_input: String(s.tanggal || ''),
            judul_lagu: String(s.judul || ''),
            pencipta_artis: String(s.artis || ''),
            kategori: String(s.kategori || 'Praise'),
            nada_dasar: String(s.nadaDasar || 'C'),
            lirik_lagu: String(s.lirik || ''),
            song_map: String(s.songMap || '')
          })).filter((r) => r.id_lagu !== '');
          if (songRows.length > 0) {
            const { error } = await supabase.from('lagu').insert(songRows);
            if (error) throw new Error(error.message);
          }
        }
      }

      if (Array.isArray(data.playlists)) {
        await supabase.from('playlist').delete().neq('id_playlist', '');
        if (data.playlists.length > 0) {
          const plRows = data.playlists.map((p) => ({
            id_playlist: String(p.id || '').trim(),
            nama_playlist: String(p.nama || ''),
            tanggal_ibadah: String(p.tanggal || ''),
            daftar_id_lagu: p.daftarLagu || p.daftarId || [],
            wl_bertugas: String(p.wlBertugas || '')
          })).filter((r) => r.id_playlist !== '');
          if (plRows.length > 0) {
            const { error } = await supabase.from('playlist').insert(plRows);
            if (error) throw new Error(error.message);
          }
        }
      }

      if (data.settings && typeof data.settings === 'object') {
        await saveChurchSettings(supabase, data.settings);
      }
      if (data.rbacMatrix && typeof data.rbacMatrix === 'object') {
        await supabase.from('pengaturan').upsert({ key: 'RBAC_MATRIX', value: JSON.stringify(data.rbacMatrix) }, { onConflict: 'key' });
      }
      if (Array.isArray(data.users) && data.users.length > 0) {
        const validUsers = data.users.filter((u) => u && String(u.username || '').trim() !== '');
        if (validUsers.length > 0) {
          const { data: existingAdmin } = await supabase.from('users').select('username, password, role').ilike('username', 'admin').maybeSingle();
          const hasAdmin = validUsers.some((u) => String(u.username || '').trim().toLowerCase() === 'admin');
          const userRows = validUsers.map((u) => ({
            username: String(u.username).trim(),
            password: u.password ? hashPassword(String(u.password).trim()) : hashPassword('123456'),
            role: String(u.role || 'viewer').trim().toLowerCase()
          }));
          if (!hasAdmin) {
            userRows.unshift(existingAdmin || { username: 'admin', password: hashPassword('admin123'), role: 'admin' });
          }
          await supabase.from('users').delete().neq('username', '');
          const { error } = await supabase.from('users').insert(userRows);
          if (error) throw new Error(error.message);
        }
      }

      const dbVersion = await incrementDbVersion(supabase);
      return { success: true, message: 'Pemulihan basis data dari file backup JSON berhasil diselesaikan!', dbVersion };
    }

    default:
      return { success: false, message: `Unknown action: ${action}` };
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-session-token, Authorization');

  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }

  try {
    const params = req.query || {};
    let postData = null;

    if (req.method === 'POST' && req.body) {
      if (typeof req.body === 'string') {
        try { postData = JSON.parse(req.body); } catch { postData = null; }
      } else if (typeof req.body === 'object') {
        postData = req.body;
      }
    }

    const action = params.action || (postData && postData.action) || '';
    if (!action) {
      res.status(400).json({ success: false, message: 'Parameter action wajib diisi.' });
      return;
    }

    const rawHeaderToken = req.headers['x-session-token'] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const sessionUser = verifySessionToken(rawHeaderToken);

    const result = await handleAction(action, params, postData, sessionUser);
    res.status(200).json(result);
  } catch (err) {
    const status = err.statusCode || 200;
    res.status(status).json({
      success: false,
      message: err.message || 'Terjadi kesalahan server.',
      authRequired: Boolean(err.authRequired)
    });
  }
};
