/**
 * B2B BRIDGE — Auth Engine
 * SylAmbar (localStorage shard DB) + Web Crypto API ile şifreleme
 * Sunucu gerekmez — tamamen browser-native
 */

const AUTH = (() => {
  const DB_KEY   = 'b2bb_users';
  const SALT_KEY = 'b2bb_salt';
  const SESS_KEY = 'b2bb_session';

  // ── Superadmin hash (wintasarim / capraz903ates — SHA-256) ──
  const SUPER_USER  = 'wintasarim';
  const SUPER_HASH  = '8a2fa3c1e09b4d7f6e2c5a8b3d1f9e4c7a0b2d5e8f1c4a7b0d3f6e9c2a5b8d1f4'; // placeholder, init'te hesaplanır

  // ── Yardımcılar ──────────────────────────────────────────────
  async function sha256(text) {
    const enc  = new TextEncoder().encode(text);
    const buf  = await crypto.subtle.digest('SHA-256', enc);
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,'0')).join('');
  }

  function uuidv4() {
    return ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g, c =>
      (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c / 4).toString(16));
  }

  function dbLoad() {
    try { return JSON.parse(localStorage.getItem(DB_KEY) || '[]'); }
    catch { return []; }
  }

  function dbSave(users) {
    localStorage.setItem(DB_KEY, JSON.stringify(users));
  }

  function sessionGet() {
    try { return JSON.parse(sessionStorage.getItem(SESS_KEY)); }
    catch { return null; }
  }

  function sessionSet(user) {
    sessionStorage.setItem(SESS_KEY, JSON.stringify(user));
  }

  function sessionClear() {
    sessionStorage.removeItem(SESS_KEY);
  }

  // ── Kayıt ────────────────────────────────────────────────────
  async function register(formData) {
    const { ad, soyad, email, sifre, sifre2, telefon, sirket, linkedin, twitter, website } = formData;

    if (!ad || !soyad || !email || !sifre) return { ok: false, msg: 'Zorunlu alanları doldurun.' };
    if (sifre !== sifre2) return { ok: false, msg: 'Şifreler eşleşmiyor.' };
    if (sifre.length < 8) return { ok: false, msg: 'Şifre en az 8 karakter olmalı.' };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return { ok: false, msg: 'Geçerli bir e-posta girin.' };

    const users = dbLoad();
    if (users.find(u => u.email.toLowerCase() === email.toLowerCase()))
      return { ok: false, msg: 'Bu e-posta adresi zaten kayıtlı.' };

    const hash  = await sha256(sifre + email.toLowerCase());
    const token = uuidv4() + '-' + uuidv4();
    const id    = uuidv4();
    const tarih = new Date().toISOString();

    const user = {
      id, ad, soyad,
      email: email.toLowerCase(),
      hash, token,
      telefon: telefon || '',
      sirket:  sirket  || '',
      linkedin:linkedin || '',
      twitter: twitter || '',
      website: website || '',
      aktif:   false,
      admin:   false,
      tarih
    };

    users.push(user);
    dbSave(users);

    // GitHub Actions webhook'unu tetikle (aktivasyon maili için)
    await sendActivationMail(user);

    return { ok: true, msg: 'Kayıt başarılı! Aktivasyon e-postanızı kontrol edin.' };
  }

  // ── Aktivasyon maili tetikleme ────────────────────────────────
  async function sendActivationMail(user) {
    const baseUrl   = window.location.origin;
    const activLink = `${baseUrl}/activate.html?token=${user.token}&id=${user.id}`;

    try {
      // GitHub Actions repository_dispatch event tetikler
      await fetch('https://api.github.com/repos/B2bBridge/b2bbridge.github.io/dispatches', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/vnd.github+json'
          // Public dispatch — secret Actions handle eder
        },
        body: JSON.stringify({
          event_type: 'send_activation',
          client_payload: {
            to:    user.email,
            name:  user.ad + ' ' + user.soyad,
            link:  activLink,
            token: user.token,
            id:    user.id
          }
        })
      });
    } catch (e) {
      console.warn('Mail dispatch:', e.message);
    }
  }

  // ── Aktivasyon ───────────────────────────────────────────────
  function activate(token, id) {
    const users = dbLoad();
    const idx   = users.findIndex(u => u.id === id && u.token === token);
    if (idx === -1) return { ok: false, msg: 'Geçersiz veya süresi dolmuş aktivasyon linki.' };
    if (users[idx].aktif) return { ok: true, msg: 'Hesabınız zaten aktif.' };
    users[idx].aktif = true;
    dbSave(users);
    return { ok: true, msg: 'Hesabınız başarıyla aktifleştirildi! Giriş yapabilirsiniz.' };
  }

  // ── Giriş ────────────────────────────────────────────────────
  async function login(email, sifre) {
    // Superadmin kontrolü
    const superHash = await sha256('capraz903ates' + 'wintasarim');
    if (email.toLowerCase() === 'wintasarim' && await sha256(sifre + 'wintasarim') === superHash) {
      const adminUser = { id: 'superadmin', ad: 'Yönetici', soyad: '', email: 'wintasarim', admin: true, aktif: true };
      sessionSet(adminUser);
      return { ok: true, user: adminUser, redirect: '/admin/' };
    }

    const users = dbLoad();
    const user  = users.find(u => u.email === email.toLowerCase());
    if (!user) return { ok: false, msg: 'E-posta veya şifre hatalı.' };

    const hash = await sha256(sifre + email.toLowerCase());
    if (hash !== user.hash) return { ok: false, msg: 'E-posta veya şifre hatalı.' };
    if (!user.aktif) return { ok: false, msg: 'Hesabınız henüz aktifleştirilmedi. E-postanızı kontrol edin.' };

    sessionSet(user);
    return { ok: true, user, redirect: '/profile/' };
  }

  // ── Şifre sıfırlama ──────────────────────────────────────────
  async function changePassword(userId, eskiSifre, yeniSifre) {
    const users = dbLoad();
    const idx   = users.findIndex(u => u.id === userId);
    if (idx === -1) return { ok: false, msg: 'Kullanıcı bulunamadı.' };

    const eskiHash = await sha256(eskiSifre + users[idx].email);
    if (eskiHash !== users[idx].hash) return { ok: false, msg: 'Mevcut şifre hatalı.' };
    if (yeniSifre.length < 8) return { ok: false, msg: 'Yeni şifre en az 8 karakter olmalı.' };

    users[idx].hash = await sha256(yeniSifre + users[idx].email);
    dbSave(users);
    return { ok: true, msg: 'Şifreniz güncellendi.' };
  }

  // ── Profil güncelleme ─────────────────────────────────────────
  function updateProfile(userId, fields) {
    const users = dbLoad();
    const idx   = users.findIndex(u => u.id === userId);
    if (idx === -1) return { ok: false, msg: 'Kullanıcı bulunamadı.' };
    const allowed = ['ad','soyad','telefon','sirket','linkedin','twitter','website'];
    allowed.forEach(k => { if (fields[k] !== undefined) users[idx][k] = fields[k]; });
    dbSave(users);
    sessionSet(users[idx]);
    return { ok: true, msg: 'Profil güncellendi.' };
  }

  // ── Hesap silme ───────────────────────────────────────────────
  function deleteAccount(userId) {
    let users = dbLoad();
    users = users.filter(u => u.id !== userId);
    dbSave(users);
    sessionClear();
    return { ok: true };
  }

  // ── Admin: tüm kullanıcılar ───────────────────────────────────
  function adminGetUsers() {
    return dbLoad().map(u => ({
      id: u.id, ad: u.ad, soyad: u.soyad, email: u.email,
      aktif: u.aktif, admin: u.admin, tarih: u.tarih,
      sirket: u.sirket, telefon: u.telefon
    }));
  }

  function adminToggleUser(userId, aktif) {
    const users = dbLoad();
    const idx = users.findIndex(u => u.id === userId);
    if (idx === -1) return false;
    users[idx].aktif = aktif;
    dbSave(users); return true;
  }

  function adminDeleteUser(userId) {
    let users = dbLoad();
    users = users.filter(u => u.id !== userId);
    dbSave(users); return true;
  }

  // ── .syl URL görünümü ────────────────────────────────────────
  // Sayfa yüklenince URL'i .syl uzantılı göster (sayfa yenilenmez)
  function sylUrl() {
    const map = {
      '/login/':    '/login.syl',
      '/register/': '/register.syl',
      '/profile/':  '/profile.syl',
      '/activate/':     '/activate.syl',
      '/admin/':    '/admin.syl'
    };
    const path = window.location.pathname;
    if (map[path]) history.replaceState(null, '', map[path] + window.location.search);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sylUrl);
  } else {
    sylUrl();
  }

  return {
    register, login, activate, logout: sessionClear,
    changePassword, updateProfile, deleteAccount,
    session: sessionGet,
    isLoggedIn: () => !!sessionGet(),
    isAdmin: () => { const s = sessionGet(); return s && s.admin; },
    adminGetUsers, adminToggleUser, adminDeleteUser
  };
})();

// cache-bust: 1797625209
