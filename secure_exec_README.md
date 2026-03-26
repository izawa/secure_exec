# secure_exec

`secure_exec.sh` は、実行時に SBPL プロファイルを生成し、`sandbox-exec` 経由でコマンドを起動する macOS 向け PoC です。

## 使い方

```bash
chmod +x ./secure_exec.sh

./secure_exec.sh -- python3 -m pip install requests
./secure_exec.sh --allow "$PWD/.venv" -- python3 -m pip install -r requirements.txt
./secure_exec.sh --preserve-env HTTPS_PROXY --preserve-env HTTP_PROXY \
  -- python3 -m pip install private-package
```

プロファイルだけ確認したい場合:

```bash
./secure_exec.sh --print-profile -- python3 -m pip install requests
```

## やっていること

- `HOME` / `TMPDIR` を一時ディレクトリへ切り替える
- `env -i` で最小環境だけ残して起動する
- `SSH_AUTH_SOCK` などのセンシティブな環境変数を落とす
- `PIP_CONFIG_FILE=/dev/null` を設定する
- `PIP_KEYRING_PROVIDER=disabled` を設定する
- 作業ディレクトリ、追加の `--allow` パス、`VIRTUAL_ENV` を read/write 許可する
- `.ssh`, `.aws`, `.gnupg`, `.netrc`, `~/Library/Keychains` を巻き込むような広すぎる許可パスを拒否する

## オプション

- `--allow PATH` : read/write 許可
- `--allow-read PATH` : read-only 許可
- `--workdir PATH` : 実行ディレクトリを指定
- `--preserve-env VAR` : 明示的に残したい環境変数を追加
- `--no-network` : outbound ネットワークを禁止
- `--print-profile` : SBPL を表示して終了
- `--debug` : `(debug deny)` を有効化してデバッグ出力

## 注意

- `sandbox-exec` / カスタム SBPL は deprecated / unsupported な扱いです。
- ここでは macOS 実機検証はしていません。PoC として扱ってください。
- SBPL は非公開仕様の要素があり、macOS バージョン差異で微調整が必要なことがあります。
- これは `.ssh` などへのアクセスを絞る補助策であって、完全な隔離ではありません。
- `preserve_env`から PATH を外して、PATH も固定値にしたほうがより安全です。
