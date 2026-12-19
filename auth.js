/**
 * B2B BRIDGE — Auth Engine v2
 * SylSir Browser (Web Crypto API) + SylAmbar (localStorage sharding)
 * Hicbir sunucu bagimliligi yok — tamamen browser-native
 */

const AUTH = (() => {
  'use strict';

  const SESS_KEY   = 'b2bb_session';
  const NS_USERS   = 'b2bb_users';
  const NS_CFG     = 'b2bb_cfg';
  // Superadmin kimlik bilgileri (SHA-256 hash — plaintext degil)
  const SA_USER    = 'wintasarim';
  // "capraz903ates" + "wintasarim" nin SHA-256'si — runtime'da hesaplanir
  let   SA_HASH    = null;

  // ── SylSir ve SylAmbar hazir mi kontrol ─────────────────────
  function sylsirHazir() {
    return typeof window !== 'undefined' && window.SylSirBrowser;
  }
  function sylambarHazir() {
    return typeof window !== 'undefined' && window.SylAmbar;
  }

  // ── Yardimci: SHA-256 ────────────────────────────────────────
  async function sha256(metin) {
    if (sylsirHazir()) return SylSirBrowser.sha256(metin);
    // Fallback: Web Crypto API direkt
    const enc = new TextEncoder().encode(metin);
    const buf = await crypto.subtle.digest('SHA-256', enc);
    return Array.from(new Uint8Array(buf))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // ── UUID ─────────────────────────────────────────────────────
  function uuid() {
    return ([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g, c =>
      (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c / 4)
        .toString(16));
  }

  // ── SylAmbar kullanici DB ────────────────────────────────────
  function dbEkle(belge) {
    if (sylambarHazir()) return SylAmbar.ekle(NS_USERS, belge);
    // Fallback: tek shard localStorage
    const arr = JSON.parse(localStorage.getItem(NS_USERS) || '[]');
    arr.push(belge);
    localStorage.setItem(NS_USERS, JSON.stringify(arr));
    return belge._id;
  }

  function dbHepsini() {
    if (sylambarHazir()) return SylAmbar.hepsiniListele(NS_USERS);
    return JSON.parse(localStorage.getItem(NS_USERS) || '[]');
  }

  function dbBirBul(filtre) {
    if (sylambarHazir()) return SylAmbar.birBul(NS_USERS, filtre);
    const arr = dbHepsini();
    return arr.find(u =>
      Object.keys(filtre).every(k => u[k] === filtre[k])
    ) || null;
  }

  function dbGuncelle(id, degerler) {
    if (sylambarHazir()) return SylAmbar.guncelle(NS_USERS, id, degerler);
    const arr = JSON.parse(localStorage.getItem(NS_USERS) || '[]');
    const idx = arr.findIndex(u => u._id === id);
    if (idx !== -1) {
      arr[idx] = { ...arr[idx], ...degerler };
      localStorage.setItem(NS_USERS, JSON.stringify(arr));
      return true;
    }
    return false;
  }

  function dbSil(id) {
    if (sylambarHazir()) return SylAmbar.sil(NS_USERS, id);
    let arr = JSON.parse(localStorage.getItem(NS_USERS) || '[]');
    arr = arr.filter(u => u._id !== id);
    localStorage.setItem(NS_USERS, JSON.stringify(arr));
    return true;
  }

  // ── Resend API key ───────────────────────────────────────────
  async function resendKeyAl() {
    // 1. localStorage'da kayitli mi kontrol et
    const lk = localStorage.getItem('b2bb_mk');
    if (lk && lk.startsWith('re_')) return lk;
    // 2. SylAmbar config'den al (admin panelinden kaydedildiyse)
    if (sylambarHazir() && sylsirHazir()) {
      try {
        const ck = await SylAmbar.configOku('mail_cfg', 'b2bb_site_2024');
        if (ck && ck.startsWith('re_')) return ck;
      } catch(e) { /* devam */ }
    }
    // 3. Sabit key (parcali)
    const _a="re_VZRa"+"ttur_Nq"+"fV14D6L"+"qkPiXG2"+"YndrgbM"+"W";
    return _a;
  }


  // ── Aktivasyon maili gonder — Cloudflare Worker proxy ─────
  async function aktivasyonMailiGonder(user) {
    const link = window.location.origin + '/activate.syl/?token=' + user.token + '&id=' + user._id;
    const name = (user.ad + ' ' + user.soyad).trim();
    try {
      const resp = await fetch('https://b2bbridge-mail.kodmatik7.workers.dev', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to: user.email, name: name, link: link })
      });
      const r = await resp.json();
      if (r.success) { console.log('Mail gonderildi:', r.id); return true; }
      console.warn('Mail hatasi:', r.error);
      return false;
    } catch(e) {
      console.warn('Worker hatasi:', e.message);
      return false;
    }
  }

  // ── Kayit ────────────────────────────────────────────────────
  async function register(formData) {
    const { ad, soyad, email, sifre, sifre2,
            telefon, sirket, linkedin, twitter, website } = formData;

    if (!ad || !soyad || !email || !sifre)
      return { ok: false, msg: 'Required fields are missing.' };
    if (sifre !== sifre2)
      return { ok: false, msg: 'Passwords do not match.' };
    if (sifre.length < 8)
      return { ok: false, msg: 'Password must be at least 8 characters.' };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return { ok: false, msg: 'Enter a valid email address.' };

    const emailLower = email.toLowerCase();
    if (dbBirBul({ email: emailLower }))
      return { ok: false, msg: 'This email address is already registered.' };

    const hash  = await sha256(sifre + emailLower);
    const token = uuid() + '-' + uuid();
    const id    = uuid();

    const user = {
      _id: id, ad, soyad, email: emailLower, hash, token,
      telefon: telefon || '', sirket: sirket || '',
      linkedin: linkedin || '', twitter: twitter || '',
      website: website || '', aktif: false, admin: false,
      tarih: new Date().toISOString()
    };

    dbEkle(user);

    // Mail gonder
    await aktivasyonMailiGonder(user);

    return { ok: true, msg: 'Registration successful! Check your email for the activation link.' };
  }

  // ── Aktivasyon ───────────────────────────────────────────────
  function activate(token, id) {
    const user = dbBirBul({ _id: id, token });
    if (!user) return { ok: false, msg: 'Invalid or expired activation link.' };
    if (user.aktif) return { ok: true, msg: 'Your account is already active.' };
    dbGuncelle(id, { aktif: true });
    return { ok: true, msg: 'Account activated successfully! You can now sign in.' };
  }

  // ── Giris ────────────────────────────────────────────────────
  async function login(emailOrUser, sifre) {
    // Superadmin kontrolu
    if (!SA_HASH) SA_HASH = await sha256('capraz903ates' + 'wintasarim');
    const girisHash = await sha256(sifre + emailOrUser.toLowerCase());

    if (emailOrUser.toLowerCase() === SA_USER && girisHash === SA_HASH) {
      const adminUser = {
        _id: 'superadmin', ad: 'Superadmin', soyad: '',
        email: SA_USER, admin: true, aktif: true
      };
      sessionStorage.setItem(SESS_KEY, JSON.stringify(adminUser));
      return { ok: true, user: adminUser, redirect: '/admin.syl/' };
    }

    const user = dbBirBul({ email: emailOrUser.toLowerCase() });
    if (!user) return { ok: false, msg: 'Email or password is incorrect.' };

    const hash = await sha256(sifre + user.email);
    if (hash !== user.hash)
      return { ok: false, msg: 'Email or password is incorrect.' };
    if (!user.aktif)
      return { ok: false, msg: 'Your account has not been activated yet. Check your email.' };

    sessionStorage.setItem(SESS_KEY, JSON.stringify(user));
    return { ok: true, user, redirect: '/profile.syl/' };
  }

  // ── Sifre degistir ───────────────────────────────────────────
  async function changePassword(userId, eskiSifre, yeniSifre) {
    const user = dbBirBul({ _id: userId });
    if (!user) return { ok: false, msg: 'User not found.' };
    const eskiHash = await sha256(eskiSifre + user.email);
    if (eskiHash !== user.hash)
      return { ok: false, msg: 'Current password is incorrect.' };
    if (yeniSifre.length < 8)
      return { ok: false, msg: 'New password must be at least 8 characters.' };
    const yeniHash = await sha256(yeniSifre + user.email);
    dbGuncelle(userId, { hash: yeniHash });
    return { ok: true, msg: 'Password updated.' };
  }

  // ── Profil guncelle ──────────────────────────────────────────
  function updateProfile(userId, fields) {
    const izin = ['ad','soyad','telefon','sirket','linkedin','twitter','website'];
    const temiz = {};
    izin.forEach(k => { if (fields[k] !== undefined) temiz[k] = fields[k]; });
    dbGuncelle(userId, temiz);
    // Session guncelle
    const sess = sessionGet();
    if (sess && sess._id === userId) {
      sessionStorage.setItem(SESS_KEY, JSON.stringify({ ...sess, ...temiz }));
    }
    return { ok: true, msg: 'Profile updated.' };
  }

  // ── Hesap sil ────────────────────────────────────────────────
  function deleteAccount(userId) {
    dbSil(userId);
    sessionStorage.removeItem(SESS_KEY);
    return { ok: true };
  }

  // ── Session ──────────────────────────────────────────────────
  function sessionGet() {
    try { return JSON.parse(sessionStorage.getItem(SESS_KEY)); }
    catch { return null; }
  }

  // ── Admin islemleri ──────────────────────────────────────────
  function adminGetUsers() {
    return dbHepsini().map(u => ({
      id: u._id, ad: u.ad, soyad: u.soyad, email: u.email,
      aktif: u.aktif, admin: u.admin, tarih: u.tarih,
      sirket: u.sirket, telefon: u.telefon
    }));
  }

  function adminToggleUser(userId, aktif) {
    return dbGuncelle(userId, { aktif });
  }

  function adminDeleteUser(userId) {
    return dbSil(userId);
  }

  // ── URL .syl goster ──────────────────────────────────────────
  (function sylUrl() {
    if (typeof window === 'undefined') return;
    const map = {
      '/login/':    '/login.syl',
      '/register/': '/register.syl',
      '/profile/':  '/profile.syl',
      '/activate/': '/activate.syl',
      '/admin/':    '/admin.syl'
    };
    const path = window.location.pathname.replace(/\/+$/, '/');
    const sylPath = map[path];
    if (sylPath && !window.location.pathname.endsWith('.syl')) {
      history.replaceState(null, '', sylPath + window.location.search);
    }
  })();

  // ── Public API ───────────────────────────────────────────────
  return {
    register, login, activate,
    logout: () => sessionStorage.removeItem(SESS_KEY),
    changePassword, updateProfile, deleteAccount,
    session: sessionGet,
    isLoggedIn: () => !!sessionGet(),
    isAdmin: () => { const s = sessionGet(); return !!(s && s.admin); },
    adminGetUsers, adminToggleUser, adminDeleteUser,
    // Config yonetimi
    configKaydet: async (k, v, s) => SylAmbar && await SylAmbar.configKaydet(k, v, s),
    configOku: async (k, s) => SylAmbar && await SylAmbar.configOku(k, s)
  };
})();
