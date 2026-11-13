# 第三者の表示

secret-miner は、次の第三者のソフトウェアの一部を含む。

## gitleaks

- 出典: https://github.com/gitleaks/gitleaks （v8.30.1 の `config/gitleaks.toml`）
- 使っている部分: 既知形式の規則の正規表現（`src/secret_miner/data/known.toml`。規則ごとの出典の規則名は、各規則の `source` にある）
- 変更: Python の `re.ASCII` で使うために、値の直後の条件を「直後が ASCII の英数字でない」に置き換え、上限の無い量指定子に上限を付け、式の途中の `(?i)` を文字クラスの形に書き換えた。一部の規則は、複数の規則を 1 つの式にまとめ、接頭辞や長さの範囲を変えた。規則ごとの変更は、`known.toml` の各規則のコメントにある
- ライセンス: MIT License（以下に全文）

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Betterleaks

- 出典: https://github.com/betterleaks/betterleaks （v1.10.1 の `config/betterleaks.toml`）
- 使っている部分: 既知形式の規則の正規表現（`src/secret_miner/data/known.toml` のうち、`source` が `betterleaks:` で始まる規則）
- 変更: Python の `re.ASCII` で使うために、値の直後の条件を「直後が ASCII の英数字でない」に置き換え、上限の無い量指定子に上限を付けた。ラベルで探す規則は、ラベルの語を絞った。規則ごとの変更は、`known.toml` の各規則のコメントにある
- ライセンス: MIT License（以下に全文）

```text
MIT License

Copyright (c) 2026 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
