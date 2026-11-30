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

// リクエストごとに端末の鍵で署名した「端末の証明」を作る（api/app/security.py の proof_message と対応）。
// トークンを盗まれても、この端末の秘密鍵（取り出し不可）がなければ使えない
async function deviceProof(method, path, token) {
  const pair = await idbGet("keypair");
  const url = new URL(path, location.href);   // ブラウザが実際に送るパス（日本語などはエンコードされる）
  const ts = Math.floor(Date.now() / 1000);
  const jti = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const tokenHash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  const message = new TextEncoder().encode(
    `device-proof-v1|${method}|${url.pathname}${url.search}|${ts}|${jti}|${tokenHash}`);
  return `${ts}:${jti}:${toBase64(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, message))}`;
}

async function api(method, path, body, { image = false } = {}) {
  const headers = { "Content-Type": "application/json" };
  const token = getToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
    headers["X-Device-Proof"] = await deviceProof(method, path, token);
  }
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
    if (e instanceof ApiError && e.status === 429) {
      showMessage(`失敗が続いたため、しばらく受け付けません。時間をおいて試してください（${e.message}）`, true);
      return;
    }
    if (e instanceof ApiError && e.status === 401 && !getToken()) {
      // ログイン失敗の理由はサーバーが教えない（攻撃者へのヒントになるため）。よくある原因だけ案内する
      showMessage(`ログインできませんでした。パスワード違いのほか、端末が承認待ち・失効していることもあります（${e.message}）`, true);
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
    showMessage(`端末を登録しました（device_id=${res.device_id}）。承認待ちです：管理者か、承認済みの別の端末で承認されるとログインできます。`);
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

  const isEditor = me.roles.includes("db2_editor");
  const permits = me.permits || [];
  $("tab-admin-btn").hidden = !me.roles.includes("admin");
  $("db2-request").hidden = !(isEditor && me.network === "outside");
  $("db2-edit").hidden = !(me.db2 === "read_write" || permits.length);

  let rule;
  if (me.db2 === "read_write") rule = "db2_editor 権限があり社内から接続しているので、閲覧と編集ができます。";
  else if (isEditor) rule = "db2_editor 権限はありますが、社外からの接続なので基本は閲覧（画像）のみです。編集したいときは下のフォームで申請し、承認されると期間限定で編集できます。";
  else rule = "db2_editor 権限がないので、閲覧（画像）のみです。";
  $("db2-rule").textContent = rule;

  $("db2-edit-hint").textContent = me.db2 === "read_write"
    ? "社内の db2_editor なので、すべての文書を編集・新規作成できます。"
    : "承認済みの文書だけ編集できます（新規作成は社内からのみ）：" +
      permits.map((p) => `#${p.doc_id}（${fmtTime(p.expires_at)} まで）`).join("、");
}

function fmtTime(iso) {
  return iso ? new Date(iso).toLocaleString([], { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
}

function el(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

const STATUS_LABEL = { pending: "承認待ち", approved: "承認済み", rejected: "却下", revoked: "取り消し", expired: "期限切れ" };

// 端末（承認待ち・有効・失効）
function deviceItem(d, reload) {
  const li = el("li");
  const head = el("div");
  const label = { pending: "承認待ち", active: "有効", revoked: "失効" }[d.status] ?? d.status;
  head.append(el("span", `status ${d.status === "active" ? "approved" : d.status}`, label),
    ` ${d.name}（${d.username} / device_id ${d.id}）${d.current ? "　← この端末" : ""}`);
  li.append(head);
  const meta = [`登録 ${fmtTime(d.created_at)}`];
  if (d.approved_at) meta.push(`${d.approved_by} が承認 ${fmtTime(d.approved_at)}`);
  if (d.revoked_at) meta.push(`失効 ${fmtTime(d.revoked_at)}`);
  li.append(el("div", "meta", meta.join(" ／ ")));
  const actions = el("div", "actions");
  const add = (label, cls, path, msg, ask) => {
    const btn = el("button", cls, label);
    btn.type = "button";
    btn.addEventListener("click", () => run(async () => {
      if (ask && !confirm(ask)) return;
      await api("POST", `/devices/${d.id}/${path}`);
      showMessage(msg);
      await reload();
    }));
    actions.append(btn);
  };
  if (d.status === "pending") add("承認", "", "approve", `端末「${d.name}」を承認しました`);
  if (d.status !== "revoked" && !d.current) add("失効させる", "danger", "revoke", `端末「${d.name}」を失効させました`,
    `端末「${d.name}」を失効させますか？この端末ではログインできなくなります。`);
  if (actions.childElementCount) li.append(actions);
  return li;
}

async function loadMyDevices() {
  const list = await api("GET", "/devices");
  const ul = $("my-devices");
  ul.replaceChildren(...list.map((d) => deviceItem(d, loadMyDevices)));
}
$("btn-my-devices").addEventListener("click", () => run(loadMyDevices));

async function loadPendingDevices() {
  const list = await api("GET", "/admin/devices?pending_only=true");
  const ul = $("pending-devices");
  ul.replaceChildren(...list.map((d) => deviceItem(d, loadPendingDevices)));
  if (!list.length) ul.textContent = "承認待ちの端末はありません";
}
$("btn-pending-devices").addEventListener("click", () => run(loadPendingDevices));

// 申請1件ぶりの表示（自分の申請一覧・管理者の一覧で共通）
function requestItem(r) {
  const li = el("li");
  const head = el("div");
  head.append(el("span", `status ${r.status}`, STATUS_LABEL[r.status] ?? r.status),
    ` 申請#${r.id}　文書#${r.doc_id}　${r.requester}（${r.device}）`);
  li.append(head, el("div", "", r.reason));
  const meta = [`申請 ${fmtTime(r.created_at)}`];
  if (r.decided_by) meta.push(`${r.decided_by} が処理 ${fmtTime(r.decided_at)}`);
  if (r.comment) meta.push(`コメント：${r.comment}`);
  if (r.status === "approved") meta.push(`${fmtTime(r.expires_at)} まで有効`);
  li.append(el("div", "meta", meta.join(" ／ ")));
  return li;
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
async function loadRaw() {
  const form = $("doc-form");
  const id = form.elements.id.value;
  if (!id) throw new Error("文書番号を入れてください");
  const doc = await api("GET", `/db2/docs/${encodeURIComponent(id)}/raw`);
  form.elements.title.value = doc.title;
  form.elements.body.value = doc.body;
}
$("btn-doc-raw").addEventListener("click", () => run(loadRaw));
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

// 編集申請（申請する側）
async function loadMyRequests() {
  const list = await api("GET", "/db2/requests");
  me = await api("GET", "/me");  // 承認されていれば編集欄を出すため、許可の状態も取り直す
  renderMe();
  const ul = $("my-requests");
  ul.replaceChildren();
  for (const r of list) {
    const li = requestItem(r);
    if (r.status === "approved") {
      const actions = el("div", "actions");
      const btn = el("button", "", "この文書を編集する");
      btn.type = "button";
      btn.addEventListener("click", () => run(async () => {
        $("doc-form").elements.id.value = r.doc_id;
        await loadRaw();
        $("doc-form").scrollIntoView({ behavior: "smooth" });
      }));
      actions.append(btn);
      li.append(actions);
    }
    ul.append(li);
  }
  if (!list.length) ul.textContent = "申請はまだありません";
}
$("btn-my-requests").addEventListener("click", () => run(loadMyRequests));
$("request-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  run(async () => {
    const f = new FormData(ev.target);
    const res = await api("POST", "/db2/requests", { doc_id: Number(f.get("doc_id")), reason: f.get("reason") });
    ev.target.reset();
    showMessage(`申請#${res.request_id} を送りました。管理者の承認を待ってください。`);
    await loadMyRequests();
  });
});

// 編集申請（管理者側）
async function loadRequests() {
  const list = await api("GET", "/admin/requests");
  const ul = $("requests");
  ul.replaceChildren();
  for (const r of list) {
    const li = requestItem(r);
    const own = r.requester === me.username;
    const actions = el("div", "actions");
    const addAction = (label, cls, path, done) => {
      const btn = el("button", cls, label);
      btn.type = "button";
      btn.addEventListener("click", () => run(async () => {
        const comment = prompt(`${label}：コメント（任意）`);
        if (comment === null) return;  // キャンセル
        await api("POST", `/admin/requests/${r.id}/${path}`, { comment: comment || null });
        showMessage(`申請#${r.id} を${done}しました`);
        await loadRequests();
        await loadAudit();
      }));
      actions.append(btn);
    };
    if (r.status === "pending" && !own) {
      addAction("承認", "", "approve", "承認");
      addAction("却下", "danger", "reject", "却下");
    }
    if (r.status === "approved" && !own) addAction("許可を取り消す", "danger", "revoke", "取り消し");
    if (own && (r.status === "pending" || r.status === "approved")) {
      actions.append(el("span", "meta", "自分の申請なので処理できません"));
    }
    if (actions.childElementCount) li.append(actions);
    ul.append(li);
  }
  if (!list.length) ul.textContent = "申請はありません";
}
$("btn-requests").addEventListener("click", () => run(loadRequests));

// 監査ログ
async function loadAudit() {
  const logs = await api("GET", "/admin/audit-logs?limit=50");
  const ul = $("audit");
  ul.replaceChildren();
  for (const l of logs) {
    const time = new Date(l.at).toLocaleTimeString();
    const net = l.network === "office" ? "社内" : "社外";
    ul.append(el("li", l.result, `${time}　${l.username ?? "-"}（${net}）　${l.action}　${l.result}　${l.target ?? ""}`));
  }
}
$("btn-audit").addEventListener("click", () => run(loadAudit));

// タブを開いたときに一覧を読み込む
for (const btn of document.querySelectorAll(".tabs button")) {
  btn.addEventListener("click", () => {
    if (btn.dataset.tab === "tab-db2" && !$("db2-request").hidden) run(loadMyRequests);
    if (btn.dataset.tab === "tab-admin") run(async () => { await loadUsers(); await loadPendingDevices(); await loadRequests(); await loadAudit(); });
    if (btn.dataset.tab === "tab-me") run(loadMyDevices);
    if (btn.dataset.tab === "tab-db1") run(loadNotes);
  });
}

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
  await loadMyDevices();
}

run(render);
