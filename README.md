# 端末認証 × ネットワーク別DBアクセス制御（ポートフォリオ）

端末の鍵で認証し、接続元ネットワーク（社内/社外）とアカウントの権限によって、機密DBへのアクセスを切り替えるシステム。
ゼロトラストの考え方で、社内からの接続も毎回検証する。

> 現在：**ステップ4まで完成＋ステップ5のVPN（WireGuard）・監査ログのダッシュボード（Grafana）**

## デモ

社外のスマホ（Cloudflareトンネル経由）で申請 → 管理者 boss が承認 → スマホで承認された文書だけ編集、の流れ。最後の画面は監査ログ。

<p align="center"><img src="docs/demo.gif" alt="社外からの編集申請と承認のデモ" width="360"></p>

## 進捗

- [x] 1. 最小構成：ログインしてDB1を読み書きできるAPI
- [x] 2. 端末の鍵認証（公開鍵の登録＋チャレンジレスポンス）
- [x] 3. アカウントの権限管理＋接続元IPで社内/社外を判定してDB2の権限を切り替え。DB2の閲覧は画像で返す
- [x] 3.5 Web版の端末クライアント（スマホのブラウザを端末として使える）
- [x] 4. 社外からDB2を編集するための申請・承認フロー（JITアクセス）＋監査ログの閲覧
- [ ] 5. 発展
  - [x] WireGuard：社外の端末がVPNでつなぐと社内扱いになる
  - [x] Grafana：監査ログの可視化
  - [ ] レプリケーション

## 構成

```
  [社内ネットワーク office 172.30.1.0/24]        [社外ネットワーク outside 172.30.2.0/24]
        端末（office コンテナ）                    端末（remote コンテナ / ブラウザ・スマホ）
                  \                                       /
                   \                                     /
                    └──────────▶  nginx  ◀──────────────┘   ← 入口はここだけ
                               172.30.1.10 ◀─────┐
                                    │            │ nginxの80番だけ通す
                                    │       VPNゲートウェイ（WireGuard）◀══ 暗号化トンネル ══ 端末（remote-vpn コンテナ）
                                    │                                                         VPN内IP 10.13.13.x
                                    │  接続元IPを X-Real-IP に入れて中継
  [バックエンド backend 172.30.0.0/24・外部への通信不可]
                                    ▼
                              認証サーバー（API）
                              │                │
                         DB1（一般業務）    DB2（機密）
                         ユーザー/端末/       閲覧用ユーザー（SELECTのみ）
                         権限/監査ログ/メモ    書き込み用ユーザー
```

## DB2（機密）のアクセスルール

| アカウント | 接続元 | 閲覧 | 編集 |
|---|---|---|---|
| `db2_editor` 権限あり | 社内 | ○（文字でも取得可） | ○ |
| `db2_editor` 権限あり | 社外 | ○（画像） | 申請 → 別の管理者が承認すると、**その文書だけ・申請した端末だけ・30分だけ**可（文字での取得も可） |
| 権限なし | 社内・社外 | ○（画像） | × |

- 権限は `admin` 権限を持つアカウントだけがAPIで付与・剥奪できる（操作は監査ログに記録）
- 閲覧はサーバーがDB2の文字データを読み取り、**画像に変換して返す**。端末には文字データを渡さない
  - 画像には閲覧者名と日時の**透かし**を入れる（スクショやOCRで持ち出されても、漏えい元をたどれるようにするため。画像化だけでは漏えいは完全には防げない）
  - 例外：`db2_editor` 権限あり＋社内から接続しているときだけ、編集のために文字のまま取得できる
- 社内/社外は端末の自己申告ではなく、サーバーが接続元IPで判定する

## 社外からの編集申請（JITアクセス）

社外にいる `db2_editor` は、編集したい文書ごとに申請し、承認されたときだけ期間限定で編集できる。
「必要なときに・必要な分だけ・短い時間だけ」権限を渡す考え方で、JIT（Just-In-Time）アクセスと呼ばれる。

```
社外の端末（db2_editor）            管理者（申請者とは別の人）
  1. 「文書#1を編集したい・理由」 ──▶  承認待ち
                                     2. 承認（または却下）
  3. 文書#1 だけ、申請した端末だけ、
     30分間、文字で取得・編集できる
                                     （期限前でも取り消せる）
```

| ルール | 理由 |
|---|---|
| 申請できるのは社外の `db2_editor` だけ（社内は申請不要） | 権限のない人に申請の窓口を開けない |
| 自分の申請は承認・却下・取り消しできない | 職務分掌。管理者でも1人で好きに機密を書き換えられないようにする |
| 許可は「文書単位・申請した端末だけ・30分」 | 漏れたときの影響範囲を小さくする（最小権限） |
| 新しい文書の作成は、承認があっても社内からのみ | 許可は既存の文書に対して出すものなので |
| 同じ文書への承認待ち・有効な申請があるうちは、重ねて申請できない | 承認者の混乱を防ぐ |
| `db2_editor` を剥奪すると、有効な許可は取り消し・承認待ちは却下 | 権限を付け直したときに、古い許可が復活しないように |
| 同じ申請を2人の管理者が同時に処理しても、片方しか通らない | DBの行ロック（`SELECT ... FOR UPDATE`）で排他制御 |

## ログイン方式（リスクベース認証）

| 接続元 | 必要なもの |
|---|---|
| 社内 | 端末の鍵の署名だけ |
| 社外 | 端末の鍵の署名 ＋ パスワード |

- 社内でも毎回署名を検証する（「社内だから無条件に通す」はしない）
- 社内で鍵だけにしているのは、社内に入るには物理的な入館が必要で、そこで一段階の確認が済んでいると考えるため。社内に侵入され、さらに端末を盗まれた場合は鍵だけで入れてしまうが、これは利便性とのトレードオフとして許容する
- **社内で鍵だけでログインしたトークンを社外に持ち出して使うと、拒否してパスワード付きの再ログインを求める**（パスワード確認をすり抜けられないように）

## 社外からVPN（WireGuard）でつなぐ

社外にいても、VPNでつないだ端末は**社内扱い**になる（鍵だけでログインでき、DB2も社内のルールで使える）。

| 接続のしかた | サーバーから見える接続元 | 判定 |
|---|---|---|
| 社内LAN | `172.30.1.128/25` | 社内 |
| 社外からVPN経由 | VPN内のIP `10.13.13.x`（端末ごとに固定） | 社内 |
| 社外から直接 | 社外のIP／ゲートウェイ経由の `172.30.1.1` | 社外 |

- VPNに入るには、**WireGuardの鍵（VPNの端末登録）と、この端末の鍵（アプリの端末登録）の両方**が必要。VPNは「どこからつないでいるか」を変えるだけで、アプリの認証は省略しない
- VPN利用者は**NATせず**、端末ごとのVPN内IPのままnginxに届く。監査ログを見れば、どのVPN端末からの操作かがわかる
- VPNゲートウェイは、トンネルから来た通信を **nginx の80番だけ**に通す（`iptables` の FORWARD を既定で拒否）。VPNに入れても、社内の他のサーバーやDBには届かない
- VPNの端末を削除すると、その場でVPNに入れなくなる。VPN経由（鍵だけ）で取ったトークンは、VPNを切って社外から使うとパスワード付きの再ログインを求められる

## 監査ログのダッシュボード（Grafana）

監査ログ（`audit_logs`）を Grafana で見られるようにした。PCのブラウザで http://localhost:3000 を開く。

<p align="center"><img src="docs/grafana.png" alt="監査ログのダッシュボード" width="760"></p>

| パネル | わかること |
|---|---|
| 操作の総数・拒否・ログイン失敗・VPN経由 | 期間内の件数。拒否や失敗が急に増えたら要確認 |
| 結果別の推移 | 許可・拒否・失敗の時間ごとの変化 |
| 接続元別 | 社内・社外・VPNの割合（VPNは接続元IP `10.13.13.x` で区別） |
| ログイン失敗が多い接続元 | 同じIPから失敗が続いていれば、総当たりや盗んだ鍵の悪用を疑う |
| 拒否・失敗の一覧 | 誰が・どこから・何をして拒否されたか |
| DB2（機密）へのアクセス | 閲覧・文字取得・編集・申請/承認。`via request:N` は申請の許可を使った編集 |

- Grafana は DB1 に、**`audit_logs` を読むことしかできない専用ユーザー**（`grafana_reader`）でつなぐ。ユーザー・端末・セッションの表は読めず、監査ログの書き換えや削除もできない
- 画面はこのPC（`127.0.0.1:3000`）からだけ開ける。ログイン必須で、新規登録・匿名閲覧はオフ。利用統計やアップデート確認の外部送信もオフにしている
- データソースとダッシュボードはファイル（`grafana/`）から自動で読み込む（Infrastructure as Code）。画面で変更しても保存されないので、設定がずれない

## 技術スタック

| 役割 | 技術 |
|---|---|
| 入口（リバースプロキシ） | nginx 1.27 |
| 認証サーバー（API） | Python 3.12 / FastAPI |
| 端末の鍵 | Ed25519（`cryptography` ライブラリ） |
| 画像化 | Pillow ＋ IPAゴシック |
| クライアント | Python製CLI（コンテナで実行）／ Web版（素のHTML/JS・WebCrypto） |
| DB | PostgreSQL 16 × 2 |
| VPN | WireGuard（Alpine Linux ＋ `wireguard-tools`、`iptables` で転送を制限） |
| 監視 | Grafana 11（PostgreSQL をデータソースにしたダッシュボード、プロビジョニングで自動設定） |
| 実行環境 | Docker Compose（Windows 11 + WSL2 Ubuntu） |

## 環境構築

### 1. 必要なもの
- WSL2 + Ubuntu
- Docker Desktop（Settings → Resources → WSL integration で Ubuntu を ON）
- Git

### 2. 起動
```bash
cp .env.example .env        # .env のパスワードを好きな値に変える
docker compose up -d --build
docker compose ps           # nginx / api / db1 / db2 が動いていればOK
```

### 3. ユーザーを作る（サーバー側）
```bash
docker compose exec api python -m app.create_user alice --admin   # 最初の管理者
docker compose exec api python -m app.create_user bob
# password: と出るので入力（画面には表示されない）
```

### 4. 端末を登録してログインする（端末側）

端末は2種類のコンテナで動かす。どちらも同じ `client/keys/` を使うので、**同じ端末を社内に持ち込む／社外に持ち出す**状況を再現できる。

| コンテナ | いる場所 |
|---|---|
| `office` | 社内ネットワーク |
| `remote` | 社外ネットワーク |

`-e DEVICE=<名前>` で、どの端末として動くかを選ぶ（鍵は `client/keys/<名前>/` に保存される）。

```bash
docker compose run --rm -e DEVICE=alice office keygen
docker compose run --rm -e DEVICE=alice office register alice alice-laptop
docker compose run --rm -e DEVICE=alice office login        # 社内 → 鍵だけでログイン

docker compose run --rm -e DEVICE=bob office keygen
docker compose run --rm -e DEVICE=bob office register bob bob-laptop
docker compose run --rm -e DEVICE=bob office login
```

### 5. 試してみる
```bash
# 自分の権限と、サーバーから見た接続元
docker compose run --rm -e DEVICE=bob office me

# 管理者が bob に DB2 の編集権限を付ける
docker compose run --rm -e DEVICE=alice office grant bob db2_editor

# bob が社内で DB2 に文書を追加して、画像で見る（client/out/ に保存される）
docker compose run --rm -e DEVICE=bob office doc-add "新製品の原価表" "製品A 原価 1,200円"
docker compose run --rm -e DEVICE=bob office doc 1

# 同じ端末を社外に持ち出す → まずはパスワード付きの再ログインを求められる
docker compose run --rm -e DEVICE=bob remote me
docker compose run --rm -e DEVICE=bob remote login
docker compose run --rm -e DEVICE=bob remote doc 1          # 画像での閲覧はできる
docker compose run --rm -e DEVICE=bob remote doc-edit 1 a b # 403 で拒否される
```

```bash
# 社外から編集を申請 → 別の管理者が社内で承認 → 社外から編集できる
docker compose run --rm -e DEVICE=bob remote request 1 "打ち合わせ中に価格を直したい"
docker compose run --rm -e DEVICE=alice office requests                     # 申請の一覧
docker compose run --rm -e DEVICE=alice office approve 1 "30分だけOK"
docker compose run --rm -e DEVICE=bob remote doc-raw 1                     # 文字で取得できる
docker compose run --rm -e DEVICE=bob remote doc-edit 1 "新製品の原価表" "製品A 原価 1,150円"
docker compose run --rm -e DEVICE=alice office audit                        # 監査ログ
```

コマンドの一覧は `docker compose run --rm office` で表示される。

### 6. Web版クライアント（ブラウザ・スマホ）

ブラウザで http://localhost:8080/ を開くと、Web版の端末クライアントが使える（PCのブラウザは社外扱い）。
鍵の作成 → 公開鍵の登録 → ログイン → DB1/DB2の操作 → 権限管理まで、画面から操作できる。

スマホから試すときは、Cloudflare の一時トンネルで公開する。**トンネルは必ず社外ネットワーク側に置く**（社内側に置くと、インターネットからのアクセスがすべて社内扱いになってしまう）。

```bash
docker run -d --name demo-tunnel --network device-auth_outside \
  cloudflare/cloudflared:2024.12.2 tunnel --no-autoupdate --url http://nginx:80
docker logs demo-tunnel 2>&1 | grep trycloudflare.com   # 表示されたURLの /app/ をスマホで開く
docker rm -f demo-tunnel                                  # 確認が終わったら必ず止める
```

### 7. VPN（WireGuard）で社外からつなぐ

VPNゲートウェイ（`vpn`）は `docker compose up` で一緒に起動する。鍵は初回起動時に `vpn/data/` に作られる（Gitには上げない）。

```bash
# VPNの端末を追加（端末用の設定が vpn/data/peers/laptop.conf にできる）
docker compose exec vpn peer.sh add laptop
docker compose exec vpn peer.sh list

# 社外の端末が、VPNにつないでからコマンドを実行する（VPN_PEER で使う設定を指定）
docker compose run --rm -e DEVICE=alice-laptop -e VPN_PEER=laptop remote-vpn login   # 社内扱いなので鍵だけ
docker compose run --rm -e DEVICE=alice-laptop -e VPN_PEER=laptop remote-vpn me      # ip が 10.13.13.x、network が office

# VPNの端末を削除（すぐにVPNに入れなくなる）
docker compose exec vpn peer.sh remove laptop
```

### 8. 監査ログのダッシュボード（Grafana）

http://localhost:3000 を開き、ユーザー `admin`・パスワードは `.env` の `GRAFANA_ADMIN_PASSWORD` でログインする。最初の画面が監査ログのダッシュボードになっている。

> Grafana 用のDBユーザーは、DB1を新しく作るときに自動で作られる（`db/db1/zz-grafana.sh`）。
> Grafana を追加する前から DB1 を使っている場合は、一度だけ手で作る：
> `docker compose exec -T db1 bash < db/db1/zz-grafana.sh`

### 停止・リセット
```bash
docker compose down        # 停止（データは残る）
docker compose down -v     # 停止＋DBのデータも消す（init.sql を変えたときはこれ）
```

## ログインの流れ（チャレンジレスポンス）

```
端末                                     認証サーバー
 |  1. ユーザー名 + device_id   ───────▶  |
 |                                        |  ランダムな nonce を作って保存（60秒・1回限り）
 |  ◀───────  2. challenge_id + nonce     |  接続元が社内か社外かも返す
 |  秘密鍵で nonce に署名                 |
 |  3. 署名（社外ならパスワードも）───▶   |  登録済みの公開鍵で署名を検証
 |  ◀───────  4. トークン（30分）          |
```

秘密鍵は端末から一度も外に出ない。サーバーが持っているのは公開鍵だけなので、サーバーのDBが漏れても端末になりすますことはできない。

## API

| メソッド | パス | 必要なもの | 内容 |
|---|---|---|---|
| GET | /health | なし | 生存確認 |
| POST | /devices | パスワード | 端末の公開鍵を登録 |
| POST | /auth/challenge | なし | ログイン1段目：チャレンジ発行 |
| POST | /auth/verify | 署名（社外ならパスワードも） | ログイン2段目：トークン発行（30分有効） |
| GET | /me | トークン | 自分の権限・接続元 |
| GET | /db1/notes | トークン | 業務メモ一覧 |
| POST | /db1/notes | トークン | 業務メモ作成 |
| GET | /db2/docs | トークン | 機密文書一覧（画像） |
| GET | /db2/docs/{id} | トークン | 機密文書（画像） |
| GET | /db2/docs/{id}/raw | `db2_editor`＋社内、または承認済みの申請 | 機密文書（文字） |
| POST | /db2/docs | `db2_editor`＋社内 | 機密文書の追加 |
| PUT | /db2/docs/{id} | `db2_editor`＋社内、または承認済みの申請 | 機密文書の編集 |
| GET | /admin/users | `admin` | ユーザーと権限の一覧 |
| POST | /db2/requests | 社外の `db2_editor` | 編集許可の申請 |
| GET | /db2/requests | トークン | 自分の申請の一覧 |
| GET | /admin/requests | `admin` | 全員の申請の一覧 |
| POST | /admin/requests/{id}/approve | `admin`（申請者以外） | 承認（30分有効） |
| POST | /admin/requests/{id}/reject | `admin`（申請者以外） | 却下 |
| POST | /admin/requests/{id}/revoke | `admin`（申請者以外） | 承認済みの許可を取り消し |
| GET | /admin/audit-logs | `admin` | 監査ログ |
| PUT | /admin/users/{name}/roles/{role} | `admin` | 権限の付与 |
| DELETE | /admin/users/{name}/roles/{role} | `admin` | 権限の剥奪 |

## 設計メモ

### ネットワーク
- APIとDBはバックエンドネットワークにしか参加させていない。端末から届くのはnginxだけで、nginxを飛ばしてAPIに直接つなぐことはできない
- バックエンドネットワークは `internal: true`（外部への通信不可）。万一APIが乗っ取られても、外へデータを送り出しにくくする
- APIが `X-Real-IP` を信用するのは、接続相手がnginx（固定IP `172.30.0.10`）のときだけ。nginxは端末が送ってきた `X-Real-IP` / `X-Forwarded-For` を上書きするので、端末が社内のIPを名乗っても効かない
- 社内として扱うのは `172.30.1.128/25`（端末に割り当てる範囲）だけ。それ以外はすべて社外扱い（判定できないときも安全側に倒す）
- **ハマった点**：社内ネットワークのゲートウェイを指定していなかったら、Dockerがゲートウェイを `172.30.1.128`（社内の範囲の中）に置いた。PCのブラウザからのアクセスはゲートウェイ経由で届くので、外からの通信が「社内」と判定されていた。ゲートウェイを `172.30.1.1` に固定して解決した。実際の会社でも、ルーターやVPNの出入口が社内のIP範囲に入っていると同じことが起きうる

### VPN（WireGuard）
- **NATせずにルーティング**している。NATするとVPN利用者が全員ゲートウェイのIPに見え、監査ログで区別できなくなるため。代わりに nginx に「`10.13.13.0/24` への返りはVPNゲートウェイへ」というルートを足している
- WireGuard は端末ごとに使ってよいVPN内IPを1つ（`/32`）に決めている（cryptokey routing）。他の端末のIPを名乗ったパケットはゲートウェイが捨てるので、VPN内でIPを偽装して別人のふりはできない
- 端末側の設定は**スプリットトンネル**（nginx 宛ての通信だけVPNに流す）。ゲートウェイ側でも nginx の80番以外は転送しないので、端末の設定を書き換えて社内の他のサーバーを狙っても届かない
- 簡単のため、端末用の WireGuard の鍵はゲートウェイ側で作っている。本番なら、端末の中で鍵を作って公開鍵だけ登録する（アプリの端末鍵と同じ考え方）
- 社外ネットワークから社内側の入口IP（`172.30.1.10`）を直接叩くと、Dockerのホスト経由で届く。ただしゲートウェイの `172.30.1.1` から来たように見えるので、社外扱いになる（PCのブラウザと同じ）。社外から「社内」と判定される道はVPNだけ

### 認証・権限
- パスワードはPBKDF2（ソルト付き・60万回）でハッシュ化して保存し、平文では持たない
- ログイン失敗時は理由（ユーザーがいない／パスワード違い／署名が不正など）を区別せず同じエラーを返す（攻撃者にヒントを与えないため）。理由は監査ログにだけ残す
- チャレンジは60秒で期限切れ・1回使ったら再利用不可。盗み見た署名を後から送り直す攻撃（リプレイ攻撃）を防ぐ。検証に失敗しても使用済みにするので、同じチャレンジで総当たりもできない
- 署名する内容に `device-auth-v1` という固定の文字を入れて、他の用途の署名を流用されないようにしている
- トークンは発行した端末と紐づけている。端末を失効（`revoked_at`）させると、その端末のトークンもすぐ使えなくなる
- 権限と接続元は、ログイン時ではなく**毎回のリクエストのたびに**確認する。権限を剥奪したら、ログインし直さなくても次の操作から効く
- 最初の管理者は、サーバーに直接入れる人がコマンドで作る（APIでは作れない）。管理者は自分の `admin` 権限を外せない（誰も管理できなくなるのを防ぐため）

### DB2（機密）
- APIはDB2に、閲覧用（SELECTだけ）と書き込み用の**別々のDBユーザー**で接続する。閲覧の処理にバグがあっても、DBの側で書き込みが拒否される
- 画像のレスポンスには `Cache-Control: no-store` を付けて、途中やブラウザにキャッシュを残さない

### Web版クライアント
- 鍵はブラウザの WebCrypto で Ed25519 を作り、**取り出し不可（`extractable: false`）**で IndexedDB に保存する。JavaScriptからでも秘密鍵の中身は読めず、署名に使うことしかできない
- トークンはタブを閉じると消える `sessionStorage` に置く
- 画面とAPIを同じnginxから配信しているので、CORSの設定が不要（別オリジンに許可を出さずに済む）
- 画面には CSP（`default-src 'self'` など）を付け、同じサーバーのファイル以外は読み込まない。外部スクリプトの混入（XSS）や、他のサイトへの埋め込みを防ぐ
- 機密画像は長押し保存や選択をしにくくしている。ただしスクショは防げないので、透かしで追跡する前提
- nginx の `absolute_redirect off`：付けないと `/` → `/app/` のリダイレクトでポート番号が落ちたり、https が http になったりした

### 監査ログ
- 申請・承認・却下・取り消しと、許可を使った操作（`doc:1 via request:3` のように根拠つき）も記録する
- 管理者は API・CLI（`audit`）・Web画面の「管理」タブから閲覧できる
- 端末登録・ログイン（成功/失敗）・権限の付与/剥奪・DB2へのアクセス（許可/拒否）を、誰が・どの端末で・どこから・何をして・結果どうだったか、で記録する
- 業務の処理とは別のDB接続で書くので、処理が失敗しても「拒否された」という記録は残る

## 確認済みのテスト（ステップ3）

| ケース | 結果 |
|---|---|
| 社内からログイン | 鍵だけでログインできる |
| 社外からログイン | パスワードも求められる。パスワード違いは 401 |
| 社内で鍵だけで取ったトークンを社外で使う | 401（パスワード付きで再ログインを求める） |
| 権限なしで DB2 を編集 | 403 |
| 管理者以外が権限を付与 | 403 |
| 管理者が `db2_editor` を付与 → 社内で DB2 を追加・文字取得・画像取得 | すべて成功 |
| `db2_editor` ありでも社外から文字取得・編集 | 403 |
| 社外から画像で閲覧 | 成功（透かしに閲覧者名と日時が入る） |
| 社外の端末が `X-Real-IP` で社内のIPを名乗る | 社外と判定される |
| 社外の端末から nginx を飛ばして API に直接つなぐ | 届かない |
| PCのブラウザ（`localhost:8080`）から | 社外と判定される |
| 管理者が自分の `admin` を外す | 400 |
| `db2_editor` を剥奪 → 次の操作 | 403（再ログインなしで即反映） |
| DB2 の閲覧用DBユーザーで DELETE | DB が拒否（permission denied） |

### Web版クライアント
| ケース | 結果 |
|---|---|
| ブラウザと同じ WebCrypto で鍵作成 → 登録 → ログイン → DB2画像取得（PC・トンネル経由の両方） | 成功 |
| 作った秘密鍵を取り出そうとする | ブロックされる |
| スマホ（トンネル経由）からログイン | 社外と判定され、パスワードを求められる。DB2は画像での閲覧のみ |
| 画面のレスポンス | CSP などのセキュリティヘッダーが付いている |

### ステップ4（申請・承認）
| ケース | 結果 |
|---|---|
| 申請前に社外から文字取得 | 403 |
| 同じ文書をもう一度申請 | 409 |
| 存在しない文書を申請 | 404 |
| 社内から申請 | 400（申請不要） |
| 管理者が自分の申請を承認 | 403（監査ログに denied） |
| 別の管理者が承認 → 社外から文字取得・編集 | 成功（監査ログに `via request:1`） |
| 承認された文書以外の文書を編集 | 403 |
| 承認があっても社外から新規作成 | 403 |
| 同じユーザーの別の端末から、承認された文書を編集 | 403（許可は申請した端末だけ） |
| 処理済みの申請をもう一度承認 | 409 |
| 承認済みの許可を取り消し → 編集 | 403 |
| 却下 | 状態が rejected になり、コメントが残る |
| 期限切れ → 編集 | 403（一覧では expired と表示） |
| 有効な許可がある状態で `db2_editor` を剥奪 → 再付与 | 許可は revoked・承認待ちは rejected になり、復活しない |

### ステップ5：VPN（WireGuard）
| ケース | 結果 |
|---|---|
| 社外からVPN経由でログイン | 接続元 `10.13.13.2`・社内と判定され、鍵だけでログインできる |
| VPN経由で DB2 の文字取得（`db2_editor`） | 200（社内のルールが効く） |
| 端末の設定を書き換えて、社内の別サーバー（`172.30.1.30:9000`）や nginx の443番を狙う | 届かない（ゲートウェイで破棄） |
| 端末の設定を書き換えて、VPN内IPを `10.13.13.50` と偽装 | どこにも届かない（WireGuard が破棄） |
| VPNの端末を削除 → 古い設定でつなぐ | 接続できない |
| VPNゲートウェイを再起動 | 登録済みの端末はそのまま使える |
| VPN経由（鍵だけ）で取ったトークンを、VPNなしの社外から使う | 401（パスワード付きの再ログインが必要） |
| 既存の社内・社外の端末、Web版 | 変わらず動く |

### ステップ5：Grafana
| ケース | 結果 |
|---|---|
| `grafana_reader` で `audit_logs` を読む | 読める |
| `grafana_reader` で `users`・`sessions` を読む | permission denied |
| `grafana_reader` で監査ログを削除 | permission denied |
| ログインせずにダッシュボードのAPIを開く | 401 |
| 社外からパスワード違いのログイン×3・承認前の文字取得・VPNからの文字取得 | ダッシュボードの各パネルに、失敗3・拒否1・VPN経由2として表示される |

<details><summary>ステップ2のテスト</summary>

| ケース | 結果 |
|---|---|
| 正しい署名＋パスワード | 200（ログイン成功） |
| 同じチャレンジをもう一度送る | 401 |
| 別の鍵で署名する | 401 |
| パスワードなし（社外） | 401 |
| パスワード違い → 同じチャレンジで正しいパスワードを再送 | どちらも 401 |
| 存在しないユーザーで他人の device_id を指定 | 401 |
| 同じ端末名で二重登録 | 409 |
</details>
