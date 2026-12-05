# Ключ подписи пакетов

`vless-lite.pem` — открытый ключ проекта (RSA 4096). Им проверяются подписи
пакетов `.apk` для OpenWrt 25+. Закрытый ключ в репозиторий не попадает.

- WSL/Linux: `~/.vless-lite/signing.key`
- Windows (резервная копия): `%USERPROFILE%\.vless-lite\signing.key`

Другой путь к закрытому ключу можно передать сборке:

```sh
APK_SIGN_KEY=/path/to/signing.key wsl -e bash packaging/build-apk.sh
```

Если ключа нет, `build-apk.sh` соберёт пакет без подписи и выведет
предупреждение.

## Доверие на роутере

```sh
mkdir -p /etc/apk/keys
wget -O /etc/apk/keys/vless-lite.pem \
  https://raw.githubusercontent.com/jeysson89/vless-lite/v1.11.0/dist/vless-lite.pem
```

После этого `apk add vless-lite-*.apk` и загрузка через LuCI не требуют
`--allow-untrusted`.

## Пересоздание ключа

Новый ключ означает, что старый открытый ключ больше не подходит: пакет
придётся подписывать новым ключом, а на роутерах обновлять
`/etc/apk/keys/vless-lite.pem`.

```sh
mkdir -p ~/.vless-lite && chmod 700 ~/.vless-lite
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
  -out ~/.vless-lite/signing.key
chmod 600 ~/.vless-lite/signing.key
openssl pkey -in ~/.vless-lite/signing.key -pubout \
  -out ~/.vless-lite/vless-lite.pem
cp ~/.vless-lite/vless-lite.pem packaging/keys/vless-lite.pem
```

Закрытый ключ (`*.key`) не коммитить.
