# waffler

Herramienta en Bash para detectar y probar bypasses de WAF a partir de una URL o de una request raw de Burp Suite.

## Uso

### Probar una URL

```bash
bash waffler.sh -u "http://target/page.php?id=1' OR 1=1-- -"
```

### Probar una request de Burp Suite

Guarda la request en un archivo (`request.txt`) y ejecútala con `-r`:

```bash
bash waffler.sh -r request.txt
```

También puedes pasarla por stdin:

```bash
cat request.txt | bash waffler.sh -r -
```

## Opciones

- `-u URL` URL completa con el payload
- `-r FILE` request raw de Burp (`-` para stdin)
- `-p PARAM` parámetro a fuzzear
- `-H "Header: valor"` header extra
- `-c "cookie=valor"` cookies
- `-x http://127.0.0.1:8080` proxy
- `-m N` límite de payloads
- `-v` modo verbose

## Demo

### Captura del target bloqueado (403)

![Captura del target bloqueado (403)](screenshots/forbidden.png)

Muestra la respuesta 403 del target: sirve para identificar la petición que luego pasaremos a la herramienta.

### Request capturada en Burp

![Request capturada en Burp](screenshots/burp-request.png)

### Edición del request en nano

![Edición del request en nano](screenshots/request-nano.png)

### Escaneo desde request de Burp

![Escaneo desde request de Burp](screenshots/scan-burp.png)

### Bypass encontrado desde request de Burp

![Bypass encontrado desde request de Burp](screenshots/bypass-burp.png)

## Estrellas

![Evolución de estrellas del repo](stars.svg)
