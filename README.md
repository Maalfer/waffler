# waffler

Herramienta en Bash para probar bypasses de WAF a partir de una URL o una request raw de Burp.

## Requisitos

- `bash`
- `curl`
- `python3`

## Uso

Con una URL:

```bash
bash waffler.sh -u "http://target/page.php?id=1' OR 1=1-- -"
```

Con una request raw de Burp:

```bash
bash waffler.sh -r request.txt
```

## Opciones básicas

- `-u URL` URL completa con el payload
- `-r FILE` request raw de Burp (`-` para stdin)
- `-p PARAM` parámetro a fuzzear
- `-H "Header: valor"` header extra
- `-c "cookie=valor"` cookies
- `-x http://127.0.0.1:8080` proxy
- `-m N` límite de payloads
- `-v` modo verbose

## Nota

Usar solo en entornos autorizados.
