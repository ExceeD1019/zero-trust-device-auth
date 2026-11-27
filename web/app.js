// 端末認証デモのWebクライアント
// ・鍵はブラウザ内で Ed25519 で作成し、秘密鍵は「取り出し不可（extractable: false）」で IndexedDB に保存する
// ・サーバーに送るのは公開鍵と署名だけ
// ・トークンはタブを閉じたら消える sessionStorage に置く
"use strict";

const $ = (id) => document.getElementById(id);

// ------------------------------------------------------------ IndexedDB（鍵と端末情報の保存）

const IDB_NAME = "device-auth";
const IDB_STORE = "device";

function idbOpen() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(IDB_STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbDo(mode, fn) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const req = fn(db.transaction(IDB_STORE, mode).objectStore(IDB_STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
const idbGet = (k) => idbDo("readonly", (s) => s.get(k));
const idbSet = (k, v) => idbDo("readwrite", (s) => s.put(v, k));
const idbDel = (k) => idbDo("readwrite", (s) => s.delete(k));

// ------------------------------------------------------------ トークン

let memoryToken = null;
function getToken() {
  try { return sessionStorage.getItem("token") ?? memoryToken; } catch { return memoryToken; }
}
function setToken(t) {
  memoryToken = t;
  try { t ? sessionStorage.setItem("token", t) : sessionStorage.removeItem("token"); } catch { /* 保存できなくてもメモリで続行 */ }
}

// ------------------------------------------------------------ 表示まわり

function showMessage(text, isError = false) {
  const el = $("message");
  el.textContent = text;
  el.className = "message" + (isError ? " error" : "");
  el.hidden = !text;
}

function showSection(id) {
  for (const s of ["unsupported", "setup", "login", "home"]) $(s).hidden = s !== id;
}

function setNetworkBadge(network) {
  const badge = $("net-badge");
  if (!network) { badge.hidden = true; return; }
  badge.textContent = network === "office" ? "社内" : "社外";
  badge.className = "badge " + network;
  badge.hidden = false;
}

// ------------------------------------------------------------ API呼び出し

class ApiError extends Error {
  constructor(status, detail) { super(`${status}: ${detail}`); this.status = status; }
}

async function api(method, path, body, { image = false } = {}) {
  const headers = { "Content-Type": "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* JSONでない */ }
    throw new ApiError(res.status, detail);
  }
  return image ? res.blob() : res.json();
}

// 操作を実行し、失敗したらメッセージを出す。トークン切れならログイン画面へ戻す
async function run(fn) {
  try {
    showMessage("");
    await fn();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && getToken()) {
      setToken(null);
      await render();
      showMessage(`ログインし直してください（${e.message}）`, true);
      return;
    }
    showMessage(e.message || String(e), true);
  }
}

// ------------------------------------------------------------ 鍵

function toBase64(buf) {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}

async function publicKeyPem(publicKey) {
  const der = toBase64(await crypto.subtle.exportKey("spki", publicKey));
  return `-----BEGIN PUBLIC KEY-----\n${der.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----\n`;
}

async function ed25519Supported() {
  if (!window.isSecureContext || !crypto.subtle) return false;
  try {
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

$("btn-keygen").addEventListener("click", () => run(async () => {
  // extractable: false → JavaScriptからも秘密鍵の中身は読み出せない（署名に使うことだけできる）
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  await idbSet("keypair", pair);
  showMessage("鍵を作成しました。次に公開鍵を登録してください。");
  await render();
}));

$("register-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const f = new FormData(ev.target);
    const pair = await idbGet("keypair");
    const res = await api("POST", "/devices", {
      username: f.get("username"),
      password: f.get("password"),
      device_name: f.get("device_name"),
      public_key: await publicKeyPem(pair.publicKey),
    });
    await idbSet("info", { username: f.get("username"), device_id: res.device_id, device_name: f.get("device_name") });
    ev.target.reset();
    showMessage(`端末を登録しました（device_id=${res.device_id}）`);
    await render();
  });
});

$("btn-forget").addEventListener("click", () => run(async () => {
  if (!confirm("この端末の鍵を削除しますか？")) return;
  await idbDel("keypair");
  await idbDel("info");
  setToken(null);
  showMessage("鍵を削除しました");
  await render();
}));

// ------------------------------------------------------------ ログイン（チャレンジレスポンス）

let pendingChallenge = null;

$("btn-challenge").addEventListener("click", () => run(async () => {
  const info = await idbGet("info");
  const pair = await idbGet("keypair");
  const ch = await api("POST", "/auth/challenge", { username: info.username, device_id: info.device_id });
  setNetworkBadge(ch.network);
  // サーバーと同じ形式のメッセージに署名する（api/app/security.py の challenge_message と対応）
  const message = new TextEncoder().encode(`device-auth-v1|${ch.challenge_id}|${ch.nonce}`);
  const signature = toBase64(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, message));

  if (!ch.password_required) {
    await finishLogin(ch.challenge_id, signature, null);
    return;
  }
  pendingChallenge = { id: ch.challenge_id, signature };
  $("login-net").textContent = "社外からの接続と判定されたので、パスワードも必要です（60秒以内に入力）。";
  $("password-form").hidden = false;
  $("btn-challenge").hidden = true;
  $("password-form").elements.password.focus();
}));

$("password-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const pw = new FormData(ev.target).get("password");
    const ch = pendingChallenge;
    pendingChallenge = null;
    ev.target.reset();
    $("password-form").hidden = true;
    $("btn-challenge").hidden = false;
    if (!ch) throw new Error("もう一度「鍵でログインする」を押してください");
    await finishLogin(ch.id, ch.signature, pw);
  });
});

async function finishLogin(challengeId, signature, password) {
  const res = await api("POST", "/auth/verify", { challenge_id: challengeId, signature, password });
  setToken(res.token);
  showMessage("ログインしました");
  await render();
}

$("btn-logout").addEventListener("click", () => run(async () => {
  setToken(null);
  showMessage("ログアウトしました");
  await render();
}));

// ------------------------------------------------------------ ログイン後

let me = null;

for (const btn of document.querySelectorAll(".tabs button")) {
  btn.addEventListener("click", () => {
    for (const b of document.querySelectorAll(".tabs button")) b.classList.toggle("active", b === btn);
    for (const t of document.querySelectorAll(".tab")) t.hidden = t.id !== btn.dataset.tab;
  });
}

function renderMe() {
  const rows = [
    ["ユーザー", me.username],
    ["端末ID", me.device_id],
    ["接続元IP", me.ip],
    ["ネットワーク", me.network === "office" ? "社内" : "社外"],
    ["権限", me.roles.length ? me.roles.join(", ") : "なし"],
    ["DB2", me.db2 === "read_write" ? "閲覧・編集できる" : "閲覧のみ（画像）"],
  ];
  const dl = $("me-list");
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v;
    dl.append(dt, dd);
  }

  $("tab-admin-btn").hidden = !me.roles.includes("admin");
  $("db2-edit").hidden = me.db2 !== "read_write";
  let rule;
  if (me.db2 === "read_write") rule = "db2_editor 権限があり社内から接続しているので、閲覧と編集ができます。";
  else if (me.roles.includes("db2_editor")) rule = "db2_editor 権限はありますが、社外からの接続なので閲覧（画像）のみです。社外からの編集は申請と承認が必要です（ステップ4で実装予定）。";
  else rule = "db2_editor 権限がないので、閲覧（画像）のみです。";
  $("db2-rule").textContent = rule;
}

// DB1
async function loadNotes() {
  const notes = await api("GET", "/db1/notes");
  const ul = $("notes");
  ul.replaceChildren();
  for (const n of notes) {
    const li = document.createElement("li");
    const title = document.createElement("strong"); title.textContent = n.title;
    const body = document.createElement("div"); body.textContent = n.body;
    const meta = document.createElement("div"); meta.className = "meta";
    meta.textContent = `#${n.id} ${n.created_by} ${new Date(n.created_at).toLocaleString()}`;
    li.append(title, body, meta);
    ul.append(li);
  }
  if (!notes.length) ul.textContent = "メモはまだありません";
}
$("btn-notes").addEventListener("click", () => run(loadNotes));
$("note-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const f = new FormData(ev.target);
    await api("POST", "/db1/notes", { title: f.get("title"), body: f.get("body") });
    ev.target.reset();
    await loadNotes();
  });
});

// DB2（画像）
let imageUrl = null;
async function showImage(path) {
  const blob = await api("GET", path, undefined, { image: true });
  if (imageUrl) URL.revokeObjectURL(imageUrl);
  imageUrl = URL.createObjectURL(blob);
  const img = $("doc-image");
  img.src = imageUrl;
  img.hidden = false;
}
$("doc-image").addEventListener("contextmenu", (e) => e.preventDefault());
$("btn-docs").addEventListener("click", () => run(() => showImage("/db2/docs")));
$("btn-doc").addEventListener("click", () => run(async () => {
  const id = $("doc-id").value;
  if (!id) throw new Error("文書番号を入れてください");
  await showImage(`/db2/docs/${encodeURIComponent(id)}`);
}));

// DB2（編集）
$("btn-doc-raw").addEventListener("click", () => run(async () => {
  const form = $("doc-form");
  const id = form.elements.id.value;
  if (!id) throw new Error("文書番号を入れてください");
  const doc = await api("GET", `/db2/docs/${encodeURIComponent(id)}/raw`);
  form.elements.title.value = doc.title;
  form.elements.body.value = doc.body;
}));
$("doc-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const f = new FormData(ev.target);
    const body = { title: f.get("title"), body: f.get("body") };
    const id = f.get("id");
    const res = id
      ? await api("PUT", `/db2/docs/${encodeURIComponent(id)}`, body)
      : await api("POST", "/db2/docs", body);
    ev.target.reset();
    showMessage(`文書 #${res.id} を保存しました`);
    await showImage(`/db2/docs/${res.id}`);
  });
});

// 管理
async function loadUsers() {
  const users = await api("GET", "/admin/users");
  const ul = $("users");
  ul.replaceChildren();
  for (const u of users) {
    const li = document.createElement("li");
    li.textContent = `${u.username}：${u.roles.length ? u.roles.join(", ") : "権限なし"}`;
    ul.append(li);
  }
}
$("btn-users").addEventListener("click", () => run(loadUsers));
$("role-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const f = new FormData(ev.target);
    const action = ev.submitter?.value === "revoke" ? "DELETE" : "PUT";
    const path = `/admin/users/${encodeURIComponent(f.get("username"))}/roles/${encodeURIComponent(f.get("role"))}`;
    await api(action, path);
    showMessage(action === "PUT" ? "権限を付与しました" : "権限を剥奪しました");
    await loadUsers();
    // 自分の権限を変えた場合に備えて表示を更新する
    me = await api("GET", "/me");
    renderMe();
  });
});

// ------------------------------------------------------------ 画面の切り替え

async function render() {
  if (!(await ed25519Supported())) { showSection("unsupported"); return; }
  const pair = await idbGet("keypair");
  const info = await idbGet("info");

  if (!pair || !info) {
    showSection("setup");
    setNetworkBadge(null);
    $("keygen-box").hidden = !!pair;
    $("register-form").hidden = !pair;
    return;
  }
  if (!getToken()) {
    showSection("login");
    $("login-device").textContent = `端末「${info.device_name}」（ユーザー ${info.username} / device_id ${info.device_id}）`;
    return;
  }
  me = await api("GET", "/me");
  setNetworkBadge(me.network);
  renderMe();
  showSection("home");
}

run(render);
