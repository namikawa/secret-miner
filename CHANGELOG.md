# 変更履歴

## [1.2.1] - 2026-12-27

### 修正

- 引用符で囲んだ文の中のラベルと値（`{"note":"PW <値>","host":"db01"}`、`headers.set("Authorization", "Bearer <値>");`）は、閉じの引用符で値を切る。これまでは、閉じの後ろに空白が無いと、後ろの項目や記号まで値に含めて範囲がずれ、`{"msg":"Token refreshed","access_token":"<値>"}` のように 64 文字を超えると、後ろの項目の値ごと見逃していた
- JSON のキーの中にラベルがあるとき（`{"Token type":"Bearer","access_token":"<値>"}`）も、後ろの項目まで含めて 64 文字を超えると、その値ごと見逃していたのを直す
- 引用符の中の値は、引用符の無い文と同じ条件で拾う。空白で区切った英字だけの値（`{"note":"PW <英字だけの値>","host":"db01"}`）は、これまでは後ろの記号が混じって拾えていたが、拾わなくなる
- 引用符・「」・`**`・括弧などで包んだ値の途中に、`<`、エスケープした引用符、`**` の中の `*` がある形（`{"password":"Ab<cd12Xy"}`、`{"password":"Ab\"cd12Xy"}`、`PW: **Ab*cd12Xy**`）でも、閉じまで拾う（中に `;password=<値>` のような別の項目や、`<br>` のようなタグがあるときを除く）。これまではそこで切り、見逃すか、値が短くなっていた
- 空白で区切った値の先頭が、長いラベルの語の残りと重なり、その後ろに英数字が続く形（`PW d3…`、`PASS word12…`、`Secret key12…`）でも、値を拾う（項目の区切りになる記号・括弧・引用符を含む値を除く）。これまでは `PWD` などの一部とみなして、見逃していた

## [1.2.0] - 2026-12-26

### 追加

- CloudFormation のパラメータの組（`{"ParameterKey":"DBPassword","ParameterValue":"<値>"}`）と出力の組（`OutputKey` と `OutputValue`）から値を拾う。JSON や YAML などの書き方のほか、AWS CLI の引数の `ParameterKey=DBPassword,ParameterValue=<値>` も対象

### 変更

- `db.root_password` や `res.data.accessToken` のように、末尾の名前がパスワードやトークンを表すコードの式と、`var`・`local`・`module`・`data`・`each` で始まる Terraform の参照を、値とみなさずに除外する
- AWS Secrets Manager の ARN（`arn:aws:secretsmanager:…:secret:<名前>`）の中では、ラベルを探さない。これまでは `secret` をラベルとみなし、後ろの名前を認証情報として出していた。`arn:aws` で始まる値は参照として除外し、ARN の中の並びは見落としの確認の対象にもしない

### 修正

- ラベルが 2 つ続く書き方（`Access Token Secret: <値>`、`パスワード Password: <値>`、`認証情報: password=<値>`、`"token": "Bearer <値>"`）と、1 行に書いた JSON などの入れ子（`{"credentials":{"password":"<値>"}}`）から値を拾う。これまでは、前のラベルが後ろのラベルと値をまとめて自分の値とみなし、見逃すか、範囲がずれていた。前の語も値かもしれない形（`PW: OldSecret → NewSecret1`、`資格情報: DB_PASSWORD: <値>`）では、どちらも出す
- `--password --host=db1` のように、ラベルの後ろにコマンドの次の引数（小文字の名前）が続くとき、その引数を値とみなさない

## [1.1.0] - 2026-12-23

### 追加

- URL の断片の先頭に書かれた値（`#access_token=<値>`）を、クエリの値と同じ規則で拾う。そこに書かれた JWT は、確度が「中」から「高」に上がる
- `{"name":"DB_PASSWORD","value":"<値>"}` のように、名前と値を別の項目に書いた組から値を拾う。対象は JSON・Python の辞書・JavaScript・Terraform・YAML の書き方

### 変更

- 途中に `${` か `{{` を含む値と、`@Microsoft.KeyVault(` で始まる値を、参照として除外する

## [1.0.1] - 2026-11-26

### 修正

- CSV・TSV・Excel で、ラベルか ID の語を含み、直前の見出しの欄を並べ替えただけの行は、空の行を挟まずに続いても新しい見出しとして読む。これまでは前の見出しの列の順のまま読み、パスワードの列を見逃して別の列の値を拾うことがあった

## [1.0.0] - 2026-11-19

初回リリース。

### 追加

- `secret-miner scan` コマンド（複数のファイルとディレクトリを 1 回で検査し、1 つのレポートにまとめる）
- テキスト（文字コードの判定）・CSV・TSV・Excel（xlsx・xlsm）の読み込みと、全角の英数字・記号の正規化
- 既知形式の規則 40 種（gitleaks・Betterleaks の規則を出典にしたものを含む）と、利用者の規則ファイル
- 日本語・英語のラベルと値、URL の中の認証情報、表の列と横の並び、近接の語の後ろの ID と値、ラベルの次の行の値の検出
- 同じ値を 1 件にまとめる処理と、確度（高・中・低）
- 値を伏せ字にした `report.html` と `findings.json`（権限 600）。標準出力・標準エラーにも値を出さない
- 見落としの確認（`--review`）と、取りこぼしの集計
- 管理者向けの伏せ字なしのレポート（`--unmasked-report`）
- 設定ファイル `secret-miner.toml`（検査の範囲と上限、出力、許可リスト、会議のパスコードの扱い、規則ファイル）
- 終了コード（0・1・2）と `--fail-on`

[1.2.1]: https://github.com/namikawa/secret-miner/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/namikawa/secret-miner/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/namikawa/secret-miner/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/namikawa/secret-miner/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/namikawa/secret-miner/releases/tag/v1.0.0
