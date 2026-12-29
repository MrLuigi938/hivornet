# shellcheck shell=sh
# shellcheck disable=SC2034  # DC wird von den aufrufenden Skripten genutzt
# Gemeinsame Hilfen für die Hivornet-Skripte (wird per "." eingebunden).

die() { printf '%s: %s\n' "$(L FEHLER ERROR)" "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

# L DEUTSCH ENGLISCH: Text in der Sprache der Installation. Die Skripte sprechen Deutsch oder Englisch;
# wer im Hive eine andere Sprache wählt (HIVE_LANG in .env), bekommt sie auf der Konsole englisch.
script_lang() {
  l=""
  [ -f .env ] && l=$(grep -E '^HIVE_LANG=' .env | tail -n 1 | cut -d= -f2-)
  [ -n "$l" ] || l=${LC_ALL:-${LANG:-de}}
  case "$l" in de*|C|C.*|POSIX) printf 'de' ;; *) printf 'en' ;; esac
}
L() { [ "${SCRIPT_LANG:=$(script_lang)}" = "de" ] && printf '%s' "$1" || printf '%s' "$2"; }

find_compose() {
  command -v docker >/dev/null 2>&1 || die "$(L "Docker ist nicht installiert (Synology: Paket 'Container Manager')." "Docker is not installed (Synology: package 'Container Manager').")"
  if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
  else
    die "$(L "Docker Compose fehlt." "Docker Compose is missing.")"
  fi
  docker info >/dev/null 2>&1 || die "$(L "Kein Zugriff auf Docker. Mit sudo ausführen." "No access to Docker. Run with sudo.")"
}

# env_get NAME: liest einen Wert aus .env, ohne die Datei als Shell-Skript auszuführen.
env_get() {
  [ -f .env ] || return 0
  grep -E "^$1=" .env | tail -n 1 | cut -d= -f2-
}

# env_set NAME WERT: setzt oder ergänzt einen Wert in .env (portabel, ohne sed -i).
env_set() {
  tmp=$(mktemp .env.XXXXXX)
  if grep -qE "^$1=" .env; then
    awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="} $1==k {print k "=" v; next} {print}' .env >"$tmp"
  else
    cat .env >"$tmp"
    printf '%s=%s\n' "$1" "$2" >>"$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" .env
}

# is_private_ip ADRESSE: privates IPv4-Netz nach RFC 1918 (10/8, 172.16/12, 192.168/16).
# CGNAT (100.64/10) zählt nicht: Dort teilen sich viele Kunden des Anbieters ein Netz.
is_private_ip() {
  case "$1" in
    10.*|192.168.*) ;;
    172.*) o=$(printf '%s' "$1" | cut -d. -f2); [ "$o" -ge 16 ] 2>/dev/null && [ "$o" -le 31 ] || return 1 ;;
    *) return 1 ;;
  esac
  printf '%s' "$1" | grep -Eq '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
}

# lan_ip: private Adresse dieses Geräts im Heimnetz, sonst leer. Eine öffentliche Adresse
# (Server mit öffentlicher IP an der Schnittstelle) wird nie geliefert: Die UI würde sonst
# im Internet lauschen (M9 des dritten Audits).
lan_ip() {
  ip=""
  if command -v ip >/dev/null 2>&1; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  fi
  is_private_ip "$ip" || ip=""
  if [ -z "$ip" ]; then
    for a in $(hostname -I 2>/dev/null); do
      if is_private_ip "$a"; then ip=$a; break; fi
    done
  fi
  printf '%s' "$ip"
}

rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }
