# リリース手順

secret-miner のリリースの手順（保守者向け）。リリースとは、main のコミットに `vX.Y.Z` のタグを打ち、GitHub Releases を作ることを指す。変更の内容は [CHANGELOG.md](../CHANGELOG.md) に記録する。

利用者は、リリースのタグを付けた Git の URL を `uv tool install` に渡して入れる。リポジトリを取得し、タグを checkout してから `uv tool install .` でも入れられる（[README の「入れ方」](../README.md#入れ方)）。Releases には配布物を添付しない。

## 変更履歴の書き方

- 利用者に影響する変更は、その変更を入れるコミット（PR）で、CHANGELOG.md の先頭の `## [未リリース]` 節に書き足す。節が無ければ作る。
- 追加 / 変更 / 修正に分け、何がどう変わったかを 1 項目 1〜2 行で書く。理由と仕様の詳細は README・docs に書く。
- 互換性の無い変更と、更新時に利用者の作業が要る変更（設定のキーの変更など）は「変更」の先頭に置く。

## 手順

手順中の `vX.Y.Z` はリリースする版、`vPREV` は直前の版に読み替える。

1. CHANGELOG.md の `## [未リリース]` を `## [X.Y.Z] - YYYY-MM-DD` に書き換える。日付はマージ日ではなくリリース日。前回のリリース以降に main へ入った変更が漏れなく載っているかを確かめ、末尾に比較のリンクを足す。

   ```sh
   git log --first-parent --oneline vPREV..main   # 前回のリリース以降に main へ入った変更
   ```

   ```markdown
   [X.Y.Z]: https://github.com/namikawa/secret-miner/compare/vPREV...vX.Y.Z
   ```

2. `pyproject.toml` の `version` と `src/secret_miner/__init__.py` の `__version__` を `X.Y.Z` にし、`uv lock` で `uv.lock` を揃える。`secret-miner --version`、レポートの見出し、`findings.json` の `version` はこの値を出す。2 か所がずれると試験が落ちる。README の「入れ方」のコマンドにあるタグ（`uv tool install git+https://github.com/namikawa/secret-miner@vPREV` と `git checkout vPREV`）も `vX.Y.Z` にする。

3. 試験と lint を手元で通す。

   ```sh
   uv run pytest
   uv run --isolated --python 3.11 pytest   # 対応する最も古い Python でも通す（開発用の .venv は変えない）
   uv run ruff check
   uv run ruff format --check
   ```

4. main にコミットして push する。リリースの準備だけの PR は作らない。

5. そのコミットに注釈付きのタグを打ち、push する。

   ```sh
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

6. GitHub Releases を作る。タグを push しただけでは Release は作られない。

   ```sh
   gh release create vX.Y.Z --verify-tag --title "vX.Y.Z" --notes-file <リリースノートのファイル>
   gh release list   # 新しい版が Latest になっていることを確かめる
   ```

   リリースノートは CHANGELOG の該当の節を元にし、末尾に CHANGELOG.md への案内を添える。ノートのファイルはコミットしない。

## タグの扱い

- タグ名は `vX.Y.Z` とし、main のコミットにだけ打つ。
- 公開したタグは付け直さず、削除もしない。リリースに誤りがあれば、次の版で直す。
