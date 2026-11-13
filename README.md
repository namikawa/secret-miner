# secret-miner

テキストと CSV のファイル群から、パスワード・API キー・トークン・秘密鍵などの認証情報らしい値を探し、値を伏せ字にした一覧（レポート）を出すコマンドラインツール。

- LLM を使わず、通信もしない。検出は決まった規則で行うので、同じ入力と規則なら結果は毎回同じになる
- 値そのものは、どの出力（ファイル、標準出力、標準エラー）にも書かない。値を確かめるときは、レポートの場所から元のデータを開く
- 動かす環境は macOS と Linux。Python 3.11 以上で、実行時の依存は標準ライブラリだけ

このバージョンは、サービスごとに決まった形式を持つ値（既知形式）と、日本語・英語のラベルと値（`パスワード：…` の形）を探す。URL の中の認証情報と、表の列の検出は、まだ含まない。設計と今後の予定は [docs/design.md](docs/design.md) にある。

## 入れ方

[uv](https://docs.astral.sh/uv/) を使う。

```sh
git clone <このリポジトリ>
cd secret-miner
uv sync
uv run secret-miner --help
```

コマンドとして入れる場合は、リポジトリのディレクトリで次を実行する。

```sh
uv tool install .
secret-miner --help
```

## 使い方

```sh
secret-miner scan PATH... [--config FILE] [--out DIR] [--fail-on {high,medium,low}]
```

- `PATH`: 検査するファイルかディレクトリ。複数並べられる。ディレクトリは再帰的にたどる
- `--config FILE`: 設定ファイル。指定が無く、カレントディレクトリに `secret-miner.toml` があれば、それを読む
- `--out DIR`: 出力先。既定は `secret-miner-reports`（カレントディレクトリからの相対）。設定より優先する
- `--fail-on`: 終了コード 1 にする確度の基準。既定は `medium`。設定より優先する

例:

```sh
secret-miner scan export/chat-1.csv export/chat-2.csv docs/
```

入力の扱い:

- 拡張子が `.csv` と `.tsv` のファイルは、1 件ずつ読み、欄ごとに検査する。それ以外はテキストとしてファイル全体を読む
- `.csv` の区切り文字は、先頭の 20 件をカンマ・タブ・セミコロンで読み、列の数が最もそろうものを使う。そろい方が同じならカンマ、タブ、セミコロンの順。どれもそろわなければカンマで読む
- CSV の見出しの行は、1 行目（空でない最初の行）とする。1 行目に、ラベルの語か ID の語（`ID`、`パスワード`、`トークン` など）と一致する欄が 1 つも無いときは、先頭の 20 行（表計算ソフトの行番号で 20 行目まで）の中で、2 つ以上の欄が一致する最初の行を見出しにする。それ以後は、空の行の直後の行で、2 つ以上の欄が一致するものだけを新しい見出しにする。見出しの欄は、末尾の括弧書きと `※` 以降を外してから語と照らす
- 同じファイル（実体のパスが同じもの）を重ねて指定しても、検査は 1 回だけ
- 引数は、ファイルを先、ディレクトリを後にし、それぞれ引数の文字列の順に並べ替えてから読む。同じファイルに複数の経路で当たるときは、最初に当たった経路（表示するパスと、glob を照らす相対パス）で扱うので、引数の順によらず結果は同じになり、直接指定したファイルはその経路が優先される
- シンボリックリンクはたどらない
- 出力先は入力から除く。出力先やその中を入力として直接指定すると、終了コード 2 で止まる
- 先頭 8 KB に NUL を含むファイルは、バイナリとして除外する（UTF-16 の BOM があるもの、設定で UTF-16 を指定したものを除く）
- 文字コードは、設定の指定、BOM（UTF-8・UTF-16）、ISO-2022-JP、UTF-8、CP932 の順に判定する。EUC-JP と BOM の無い UTF-16 は、設定で指定する
- 全角の英数字・記号は半角と同じ規則で拾う

検出する既知形式（規則は `src/secret_miner/data/known.toml`）:

| 規則の ID | 内容 | 出典 | 確度 |
|---|---|---|---|
| `private-key` | 秘密鍵（PEM）。JSON の中で改行が `\n` になったものを含む | gitleaks | 高 |
| `aws-access-key-id` | AWS のアクセスキー ID（`AKIA`・`ASIA`）。単独なら「中」、組（下記）なら「高」 | gitleaks | 中 |
| `aws-secret-access-key` | AWS のシークレットアクセスキー（`aws_secret_access_key = …`・`"SecretAccessKey": "…"` の形と、アクセスキー ID の組の相手） | Betterleaks | 高 |
| `azure-storage-account-key` | Azure Storage の接続文字列の `AccountKey=` | Betterleaks | 高 |
| `azure-ad-client-secret` | Azure AD のクライアントシークレット | gitleaks | 高 |
| `google-api-key` | Google の API キー（`AIza`） | gitleaks | 高 |
| `google-oauth-client-secret` | Google の OAuth クライアントシークレット（`GOCSPX-`） | 独自 | 高 |
| `google-oauth-access-token` | Google の OAuth アクセストークン（`ya29.`） | 独自 | 高 |
| `google-oauth-refresh-token` | Google の OAuth リフレッシュトークン（`1//0`） | 独自 | 高 |
| `github-token` | GitHub のトークン（`ghp_`・`gho_`・`ghu_`・`ghs_`・`ghr_`・`github_pat_`） | gitleaks | 高 |
| `gitlab-pat` | GitLab のアクセストークン（`glpat-`） | gitleaks | 高 |
| `npm-access-token` | npm のアクセストークン（`npm_`） | gitleaks | 高 |
| `pypi-upload-token` | PyPI のアップロードトークン（`pypi-`） | gitleaks | 高 |
| `dockerhub-pat` | Docker Hub のアクセストークン（`dckr_pat_`） | Betterleaks | 高 |
| `atlassian-api-token` | Atlassian の API トークン（`ATATT3`） | gitleaks | 高 |
| `huggingface-access-token` | Hugging Face のアクセストークン（`hf_`） | gitleaks | 高 |
| `slack-token` | Slack のトークン（`xox` で始まるもの） | gitleaks | 高 |
| `slack-app-token` | Slack のアプリのトークン（`xapp-`） | gitleaks | 高 |
| `notion-api-token` | Notion の API トークン（`ntn_`） | gitleaks | 高 |
| `notion-integration-secret` | Notion の内部連携のトークン（以前の形式。`secret_`） | 独自 | 高 |
| `figma-pat` | Figma のアクセストークン（`figd_`） | Betterleaks | 高 |
| `shopify-token` | Shopify のトークン（`shpat_`・`shpca_`・`shppa_`・`shpss_`） | gitleaks | 高 |
| `meta-access-token` | Meta のアクセストークン（`EAA`） | gitleaks | 高 |
| `stripe-key` | Stripe のキー（`sk_live_`・`rk_live_` など） | gitleaks | 高 |
| `sendgrid-api-key` | SendGrid の API キー（`SG.`） | gitleaks | 高 |
| `openai-api-key` | OpenAI の API キー | gitleaks | 高 |
| `anthropic-api-key` | Anthropic の API キー（`sk-ant-`） | gitleaks | 高 |
| `slack-webhook-url` | Slack の Webhook の URL | gitleaks | 高 |
| `discord-webhook-url` | Discord の Webhook の URL | 独自 | 高 |
| `google-chat-webhook-url` | Google Chat の Webhook の URL | 独自 | 高 |
| `teams-webhook-url` | Microsoft Teams の Webhook の URL（`webhook.office.com`） | gitleaks | 高 |
| `authorization-header` | `Authorization: Bearer ...`・`Authorization: Basic ...` | gitleaks | 高 |
| `jwt` | JWT | gitleaks | 中 |
| `otpauth-secret` | 2 要素認証の秘密（`otpauth://...?secret=` の値） | 独自 | 高 |
| `bitlocker-recovery-key` | BitLocker の回復キー（6 桁の数字が 8 組） | 独自 | 高 |
| `curl-user` | `curl -u <ID>:<値>`・`curl --user <ID>:<値>` の値 | gitleaks | 高 |
| `mysql-password` | `mysql -p<値>`・`mysql --password=<値>` の値（`mysqldump` などを含む） | 独自 | 高 |
| `sshpass-password` | `sshpass -p <値>` の値 | 独自 | 高 |
| `bcrypt-hash` | パスワードのハッシュ（bcrypt。`$2a$`・`$2b$`・`$2y$`） | 独自 | 低 |
| `argon2-hash` | パスワードのハッシュ（argon2。`$argon2`） | 独自 | 低 |

出典の「gitleaks」は gitleaks v8.30.1、「Betterleaks」は Betterleaks v1.10.1 の規則を元にしたもの、「独自」はこのツールの規則。規則ごとの出典の規則名と、出典から書き換えたところは、`known.toml` の各規則の `source` とコメントにある。

既知形式の扱い:

- AWS のアクセスキー ID は、単独では秘密ではないので「中」にする。同じ検査の単位（テキストのファイル全体か、CSV の 1 つの欄）の中で、同じ行か前後 3 行に、40 文字の英数字と `/`・`+` の並び（前後が英数字・`/`・`+` でなく、英大文字と英小文字の両方を含むもの。git のコミットの SHA のような小文字の 16 進数だけの並びは含まない）があれば、それをシークレットアクセスキーとして拾い、組として両方を「高」にする。4 行以上離れていれば組にしない。アクセスキー ID の無いところの 40 文字の並びは拾わない
- 文書の例として公開されている値（AWS のアクセスキー ID の `...EXAMPLE`、シークレットアクセスキーの `...EXAMPLEKEY` を含むもの）は拾わず、組の相手にもしない
- 認証ヘッダとコマンドの引数（`curl-user`・`mysql-password`・`sshpass-password`）は、値が `$`・`<`・`{`・`%` で始まるもの（`$PASSWORD`、`<password>`、`{token}`、`%PASS%` のような変数の参照やひな形）を拾わない。値が伏せ字・空欄（`****`、`xxxx`）か、ひな形・コードの式（`YOUR_ACCESS_TOKEN`、`your-password`、`os.environ[...]`）のものも拾わない
- 同じ位置を複数の規則が拾ったときは、1 件にまとめて確度の高い方を採り、根拠の規則の ID をすべて残す
- 一方の値の区間がもう一方の値の区間を含むとき（Google Chat の Webhook の URL の中の API キーなど）は、含む方（長い方）の 1 件にまとめ、含まれる方の規則の ID を根拠に足す。確度は高い方を採る。区間が一部だけ重なるときは、両方を残す

### 規則ファイルの項目

`known.toml` の各規則は、次の項目を持つ。項目が足りないか、知らない項目があると、規則ファイルの誤り（終了コード 2）になる。

- 必ず持つもの: `id`（規則の ID）、`name`（表示名）、`kind`（種類）、`confidence`（確度。`high`・`medium`・`low`）、`keywords`（前置きのキーワード。英小文字。どれも検査の単位に無ければ正規表現を実行しない）、`regex`（正規表現）、`group`（値にあたるグループの番号。0 は一致の全体）、`show_prefix`（レポートで見せてよい接頭辞の長さ）、`source`（出典。`gitleaks:<規則名>`、`betterleaks:<規則名>`、このツール独自の規則は `secret-miner`）、`source_version`（出典の版。独自の規則は `-`）、`example`（試験用の値の型）
- 必要に応じて持つもの: `ignore_values`（値が一致したら捨てる正規表現の一覧。公開例の除外に使う）、`free_form`（`true` なら、値の形が決まっていない規則。認証ヘッダとコマンドの引数に付けている）

`example` の書き方: `{種類:長さ}` が、その種類の文字を長さの数だけ並べた部分になり、それ以外の文字はそのまま使う（例: `ghp_{alnum:36}`、`curl -u {lower:6}:{alnum:16}`）。種類は `alnum`（英数字）、`alpha`（英字）、`upper`（英大文字）、`lower`（英小文字）、`digit`（数字）、`hex`（16 進数の英小文字と数字）、`base64`、`base64url`、`base32`。型から作った文字列は、規則の正規表現に当たる書き方にする。試験は、この型から実行時に値を作って、前後が日本語・全角・JSON の文字列の中・CSV の欄の中で検出できることを確かめる。型にはトークンそのものを書かない（接頭辞だけを書く）。

正規表現は、Python の `re` に `re.ASCII` を付けて使う（単語の境界と `\w` を ASCII の文字だけで判定する）。量指定子には上限を付ける。Python で意味が変わる記法と、Go の正規表現だけの記法（POSIX の文字クラス `[[:alpha:]]`、式の途中に置いた全体のフラグ `a(?i)b`、`\z`、`\Q…\E`、`\p{…}`、`\x{…}`、`(?U)`、`x{,n}` など）は、読み込みのときに、規則の ID を示す誤りになる（式の中身は出さない）。

### ラベルと値

`パスワード：<値>` のように、認証情報を示すラベルの後ろの値を拾う。テキストでも CSV の欄の中でも同じように拾う。規則の ID は、パスワード系のラベルなら `label-password`、シークレット系のラベルなら `label-secret`。値の文字は、レポートに見せない。

- ラベルの語は `src/secret_miner/data/labels.toml` の `password`（パスワード、PW、暗証番号、合言葉 など）と `secret`（API キー、トークン、client secret、`X-API-Key` など）。長音の異体、半角カナ、字の間の空白（`Ｐ　Ｗ`）、`api_key`・`api-key`・`API キー` のような書き分けも、同じ語として照らす
- 英字のラベルは、前後が英字でないときだけラベルとみなす（`PWA`、`passport`、`bypass` は拾わない）。英字の後ろに大文字で始まるラベルが付いた形（`DBPW:`、`dbPassword:`）は、区切り記号があり、値が強いときだけ拾う。`_`・`-`・`.` でつないだ識別子は、末尾がラベルの語で終わるときだけラベルとみなす（`DB_PASSWORD`、`aws_secret_access_key` は拾い、`password_reset_url`、`max_tokens` は拾わない）。「パス」は、直前がカタカナでなく、直後に区切り記号があるときだけラベルとみなす（`ファイルパス` は拾わない）
- 区切り: `:`、`=`、`→`、`⇒`、`->`、`=>`、`>`、`…`、`・・・`、前後に空白のある `-`、`は`、`|`、タブ。JSON・YAML の `"password": "<値>"` の形を含む。空白だけの区切りと英語の `is` は、値が検出用の値らしい文字列（6〜64 文字の ASCII の並びで、英字と数字の両方か記号を含み、識別子・拡張子付きの名前・バージョン番号・日付でないもの）のときだけ拾う
- ラベルを括弧で囲んだ形（`【パスワード】`、`[PW]`、`<PW>`）、飾り（`**パスワード**：`）、括弧書きか `※` で始まる 15 文字までの注記（`パスワード（初期）：`）、行頭の箇条書きの記号と引用の `>`、`ID/PW：<ID>/<値>` の形に対応する
- 値の切り出し: 包む記号（「」、『』、引用符、バッククォート、`**`、括弧、【】）を外し、空白でない ASCII の文字の並びを値とする。日本語の文字か空白で切り、末尾の全角の記号（`）`、`，` など）と、対応の取れない閉じ括弧・引用符は値に含めない。`&`・`;` の後ろに `<名前>=` が続くところと、HTML のタグの始まりの `<` で切る
- 捨てる値: 日本語で始まるもの（「別途お送りします」）、単位の語が続くもの（`8文字以上`）、区切りが「は」か空白で助詞が続くもの（`PW は Slack で送ります`）、伏せ字・空欄（`****`、`●●●`、`N/A`）、ひな形・変数の参照・コードの式（`<password>`、`${PASSWORD}`、`%PASSWORD%`、`your-api-key`、`os.environ[...]`、`config.password`、`null`）、説明に使う英単語（`required`、`none` など）、メールアドレス・ファイルのパス・日付・時刻・バージョン番号、4 文字未満と 4,096 文字超、シークレット系のラベルの数字だけか 8 文字未満の値（`トークン数：1234`）、URL の中で始まる値
- URL（`<スキーム>://…`）の中では、ラベルと値を探さない（URL の中の認証情報は、まだ検出しない）。URL の終わりは、空白、日本語の文字、引用符、`<`、`>` の手前とし、末尾の `.`、`,`、`;` と、URL の中に対応する `(` が無い `)` は含めない。既知形式は URL の中でも探す
- 「合言葉」「パスフレーズ」「秘密の質問の答え」に区切り記号で続く日本語は、行末・句点・閉じ括弧までを値とし、2〜20 文字で、言及を示す語（別途、後ほど、連絡 など）を含まないときだけ拾う。パスワード系のラベルに続く 3 桁の数字も拾う。どちらも確度は「低」

確度:

| 書き方 | 値が強い | 値が弱い |
|---|---|---|
| ラベル＋区切り記号（括弧で囲んだラベル、`は` を含む） | 高 | 中 |
| ラベル＋空白だけ、英語の `is` | 中 | 低 |

値が強いとは、8 文字以上で、文字の種類（英大文字・英小文字・数字・記号）が 2 種以上あること。既定値・弱いパスワードに見える値（`password`、`changeme`、`admin`、`1234` など）、`Cookie` の値、「合言葉」などに続く日本語の値、3 桁の数字は、捨てずに「低」にする。値の判定に使う語の一覧（既定値・弱いパスワード、説明に使う英単語、単位の語、言及を示す語など）は `src/secret_miner/data/values.toml` にある。

同じ位置を既知形式とラベルの両方が拾ったときは、1 件にまとめて確度の高い方を採り、根拠の規則の ID をすべて残す。一方の値の区間がもう一方を含むときは、含む方の 1 件にまとめる。

## 出力

実行ごとに、出力先の下に `YYYYMMDD-HHMMSS`（ローカル時刻）の名前のディレクトリを権限 700 で作り（同じ名前があれば末尾に `-2`、`-3` … を付ける）、次の 2 つのファイルを権限 600 で置く。

標準出力には、件数とレポートの場所だけを出す。一部のみ検査・未検査のファイルと警告は、標準エラーに出す。

### report.md

人が読むレポート。節は次の 4 つ。

1. 概要: 検査したファイルの数と量、一部のみ検査・未検査のファイルの数、確度ごとの件数、警告の数
2. 検出の一覧（確度の高い順）: 番号、確度、種類、値の伏せ字、場所、前後の文脈。同じ値は 1 件にまとめ、場所の一覧を続けて載せる
3. 未検査・一部のみ検査のファイルと警告（理由付き）
4. この検査で分からないこと

値の伏せ字は、既知形式なら形式を示す接頭辞と長さ（`ghp_…（40 文字）`）、接頭辞を見せない規則なら長さと文字の種類（`•••（40 文字・英大／英小／数字）`）にする。見せる接頭辞が今回検出したほかの値を含むときは、接頭辞を見せない。前後の文脈は前後 40 文字で、検出した値と、3 文字以上の ASCII の英数字・記号の並びを伏せてある。並びのうちラベルの語（`password`、`PW` など）にあたる部分だけは伏せずに残し、その前後に残る 3 文字未満の記号（`:`、`=` など）も残す。

場所の書き方:

```text
docs/ops/accounts.md  33 行目・12 桁目
export/chat-1.csv  1,235 行目・text 列・567 文字目（ファイルの 5,678 行目から）
```

CSV の行番号は、表計算ソフトで開いたときの番号（1 件目が 1 行目）。引用符の中の改行で 1 件が複数行にわたることがあるので、その件が始まるファイルの行も併記する。列名は、40 文字以内で、数字を含まず、記号が `_`・`-`・空白・括弧だけのときに名前で出し、それ以外は列番号で出す。ファイル名に検出した値があれば、パスの中でも伏せる。

### findings.json

機械が読む結果。値は伏せ字だけを持つ。値から作ったハッシュも持たない。

- `tool`、`version`: ツールの名前と版
- `started_at`: 実行を始めた日時（ローカル時刻、ISO 8601）
- `fail_on`: 終了コードの基準（`high`・`medium`・`low`）
- `exit_code`: 終了コード
- `summary`: 集計
  - `files_inspected`: 検査したファイルの数（一部のみ検査を含む）
  - `files_partial`、`files_unscanned`、`files_excluded`: 一部のみ検査、未検査、想定内の除外（バイナリなど）のファイルの数
  - `bytes_inspected`: 検査したファイルの量（バイト）
  - `findings`: 検出の件数（同じ値は 1 件）
  - `by_confidence`: 確度ごとの件数（`high`・`medium`・`low`）
  - `warnings`: 警告の数
- `findings`: 検出の一覧（確度の高い順）
  - `id`: レポートの中だけで使う番号（`#1`、`#2` …）
  - `confidence`: 確度。場所ごとの確度のうち最も高いもの
  - `kind`、`name`: 種類と表示名
  - `rule_ids`: 根拠の規則の ID
  - `masked_value`: 値の伏せ字
  - `length`: 値の文字数
  - `locations`: 場所の一覧
    - `path`: 表示するパス（引数に書いたパスを先頭に付けた形）
    - `kind`: `text`（テキスト）、`csv`（CSV・TSV の欄）、`path`（ファイルのパスそのもの）
    - テキスト: `line`、`column`（1 始まり）
    - CSV・TSV: `row`（何件目か）、`column_index`（何列目か）、`column_name`（出してよい列名。出さないときは `null`）、`char`（欄の中の文字位置）、`start_line`（その件が始まるファイルの行）
    - パス: `char`（パスの中の文字位置）
    - `display`: 場所の表示（report.md と同じ形）
    - `confidence`、`rule_ids`: その場所の確度と根拠
    - `context`: 伏せた前後の文脈
- `files`: 未検査・一部のみ検査・除外のファイル（`path`、`status`、`reasons`、`affects_exit_code`）。`status` は `partial`・`unscanned`・`excluded`
- `warnings`: 警告（`path`、`message`）

## 終了コード

| コード | 意味 |
|---|---|
| 0 | 最後まで検査し、基準以上の確度の候補が無い |
| 1 | 最後まで検査し、基準以上の確度の候補がある（基準は `--fail-on`。既定は「中」） |
| 2 | 検査が欠けたか、続けられなかった: 設定の誤り、入力の拒否、読み込みの失敗、一部のみ検査・未検査のファイル（バイナリなど想定内の除外を除く）、検査したファイルが 0 件 |

一部のみ検査になるのは、UTF-8 として読めない箇所を置換して読んだファイル、引用符が崩れていたり欄が上限を超えたりしてテキストとして読み直した CSV。未検査になるのは、テキストの上限を超えたファイル、読み込みに失敗したファイル。

エラーと警告は、決まった文言と、ファイルの表示パス・行番号・規則の ID・このツールが決めた設定の表とキーの名前（`[scan]`、`scan.max_text_mb` など）だけで書く。入力の中身、入力された値、例外の文字列は出さない。設定ファイルに知らない表やキーがあるときも、その名前は出さず、どの表の中かだけを示す。標準出力・標準エラー・レポートに出す文字列は、最後にもう一度、今回検出した値を伏せてから出す。

## 設定

設定ファイルは TOML で書く。このバージョンで読むのは次のキーだけで、それ以外の表とキーは誤り（終了コード 2）になる。

```toml
# secret-miner.toml
[scan]
include = ["**/*.csv", "**/*.md"]        # 含めるファイル（glob）
exclude = ["**/.git/**", "archive/**"]   # 除くファイル（glob）
max_text_mb = 50                         # テキストとして丸ごと読むファイルの上限（MB）
max_csv_field_mb = 64                    # CSV の 1 つの欄の上限（MB。1 MB を 1,048,576 文字として数える）
encoding = { "legacy/**" = "euc_jp", "*.u16.txt" = "utf-16-le" }  # ファイルごとの文字コード

[output]
dir = "secret-miner-reports"             # 出力先（カレントディレクトリからの相対）
fail_on = "medium"                       # "high" / "medium" / "low"
```

- glob の `**` は 0 個以上のディレクトリ、`*` と `?` は `/` を含まない文字に当たる。表示するパス（先頭の `./` を除く）か、引数のディレクトリからの相対パスのどちらかに当たれば、当たったとみなす
- `include` と `exclude` は、ディレクトリをたどって見つけたファイルにかける。引数で直接指定したファイルは、いつも検査する
- `encoding` は、最初に当たった glob の文字コードで読む。読めなければ、そのファイルは未検査になる
- `max_text_mb` と `max_csv_field_mb` には、正の有限の数を書く（小数も書ける）。`inf` と `nan`、0 以下の数は誤り（終了コード 2）になる
- 上限が扱える最大の値（Python の `sys.maxsize`。CSV の欄の上限は文字数、テキストの上限はバイト数で数える）を超えるときは、その最大の値に丸める

## 限界

「検出なし」は、認証情報が無いことの証明ではない。決まった手がかりの無い書き方は拾えず、伏せ字も、検出しなかった値を伏せきれないことがある。詳しくは、設計書の「この検査の限界」（[docs/design.md](docs/design.md) の 16 章）を見る。同じ内容を、毎回レポートの最後にも書く。

値の見つかったテキストのファイルは、レポートを作り終えるまで全体をメモリに持つ。大きなファイルが多いと、メモリを多く使う。

検査にかけるデータの写しと、レポートは、どちらも機微な情報になる。読める人を絞り、古いレポートは保管期間を決めて消す。

## 開発

```sh
uv sync
uv run pytest
uv run ruff check
uv run ruff format --check
```

試験に使う偽の値は、試験の実行時に作る。実在の形のトークンを、文字列のままリポジトリに置かない。

## ライセンス

MIT License（[LICENSE](LICENSE)）。既知形式の規則の一部は gitleaks と Betterleaks（いずれも MIT License）の規則を出典にしている。第三者の表示は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) にある。
