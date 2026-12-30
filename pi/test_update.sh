#!/bin/sh
# Prüft die Eingangsprüfungen von hivornet-update ohne root, ohne Netz und ohne systemd:
# Anfrage-Datei (N17), Versionsformat und Schutz vor älteren Versionen (M7, Audit 3).
# Downloads scheitern absichtlich (Ersatz für curl und wget); geprüft wird, bis wohin das
# Skript kommt.
#
#   sh pi/test_update.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
up="$here/rootfs/usr/local/sbin/hivornet-update"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FEHLER: $*" >&2; exit 1; }

mkdir -p "$t/bin" "$t/root/var/lib/hivornet" "$t/root/opt/hivornet"
for c in curl wget; do
  printf '#!/bin/sh\necho "%s $*" >>"%s/calls"\nexit 22\n' "$c" "$t" >"$t/bin/$c"
done
printf '#!/bin/sh\necho aarch64\n' >"$t/bin/uname"
chmod +x "$t/bin/"*
REQ="$t/root/var/lib/hivornet/update-request"
ST="$t/root/var/lib/hivornet-update/status"

run() { # run [ANFRAGE]; Rückgabe: Exit-Code des Updaters
  rm -f "$t/calls"
  [ $# -eq 0 ] || printf '%s\n' "$1" >"$REQ"
  rc=0
  PATH="$t/bin:$PATH" HIVORNET_TEST_ROOT="$t/root" sh "$up" >"$t/out" 2>&1 || rc=$?
  return $rc
}
downloaded() { [ -s "$t/calls" ]; }

printf 'v0.7.0-beta.3\n' >"$t/root/opt/hivornet/VERSION"

# Ungültige Angaben: kein Download
for bad in "0.8.0" "v0.8" "v0.8.0;reboot" "v0.8.0 x" "../v0.8.0"; do
  if run "$bad"; then fail "ungültige Version angenommen: $bad"; fi
  if downloaded; then fail "Download trotz ungültiger Version: $bad"; fi
  grep -q "ungültige Versionsangabe" "$ST" || fail "Status ohne Grund: $bad"
done

# Ältere Versionen: abgelehnt, kein Download (M7)
for old in v0.7.0-beta.2 v0.7.0-alpha.9 v0.6.9 v0.6.1-beta.2 v0.1.0; do
  if run "$old"; then fail "ältere Version angenommen: $old"; fi
  if downloaded; then fail "Download einer älteren Version: $old"; fi
  grep -q "älter als die installierte" "$ST" || { cat "$ST"; fail "Status nennt den Grund nicht: $old"; }
done
[ ! -e "$REQ" ] || fail "Anfrage nach Ablehnung nicht entfernt"

# Gleiche und neuere Versionen: Prüfung bestanden, Download wird versucht
for new in v0.7.0-beta.3 v0.7.0-beta.10 v0.7.0-rc.1 v0.7.0 v0.7.1 v0.8.0-beta.1 v1.0.0; do
  if run "$new"; then fail "Download sollte im Test scheitern: $new"; fi
  downloaded || { cat "$t/out"; fail "kein Download für $new"; }
  grep -q "Download von hivornet-$new-linux-arm64.tar.gz nicht möglich" "$ST" || { cat "$ST"; fail "Status für $new"; }
done

# Ohne VERSION-Datei (sehr alte Images): keine Sperre, Download wird versucht
rm "$t/root/opt/hivornet/VERSION"
run v0.6.0 || true
downloaded || fail "ohne VERSION-Datei blockiert"
printf 'v0.7.0-beta.3\n' >"$t/root/opt/hivornet/VERSION"

# Ordner als Anfrage (N17): wird entfernt, die nächste Anfrage geht wieder
mkdir -p "$REQ/sub" && : >"$REQ/sub/x"
run || fail "Ordner als Anfrage: Fehler statt still verwerfen"
[ ! -e "$REQ" ] || fail "Ordner als Anfrage nicht entfernt"
run v0.6.0 || true
grep -q "älter als die installierte" "$ST" || fail "Anfrage nach dem Ordner nicht bearbeitet"
# Signatur (Audit 4): ohne SHA256SUMS.sig oder mit ungültiger Signatur nichts einspielen.
# curl liefert hier Dateien aus einem lokalen Ordner; das installierte Programm ($DEST/hive)
# ist ein Ersatz, dessen Prüfergebnis der Test vorgibt.
rel="$t/rel"; mkdir -p "$rel"
pkg=hivornet-v0.8.0-linux-arm64.tar.gz
printf 'paket' >"$rel/$pkg"
# Zeile selbst bauen: sha256sum unter Windows schreibt "*Datei" statt "  Datei"
printf '%s  %s\n' "$(sha256sum <"$rel/$pkg" | cut -d' ' -f1)" "$pkg" >"$rel/SHA256SUMS"
cat >"$t/bin/curl" <<EOS
#!/bin/sh
echo "curl \$*" >>"$t/calls"
for a; do out=\$url; url=\$a; done
f="$rel/\${url##*/}"
[ -f "\$f" ] || exit 22
cp "\$f" "\$out"
EOS
chmod +x "$t/bin/curl"
# shellcheck disable=SC2016 # $1 und $(...) gehören in das erzeugte Skript
printf '#!/bin/sh\n[ "$1" = verify-release ] || exit 0\nexit $(cat "%s/verify-rc")\n' "$t" >"$t/root/opt/hivornet/hive"
chmod +x "$t/root/opt/hivornet/hive"

echo 0 >"$t/verify-rc"
if run v0.8.0; then fail "ohne Signatur eingespielt"; fi
grep -q "Signatur nicht abrufbar" "$ST" || { cat "$ST" "$t/out"; fail "fehlende Signatur nicht gemeldet"; }

printf 'c2ln\n' >"$rel/SHA256SUMS.sig"
echo 1 >"$t/verify-rc"
if run v0.8.0; then fail "mit ungültiger Signatur eingespielt"; fi
grep -q "Signatur ungültig" "$ST" || { cat "$ST" "$t/out"; fail "ungültige Signatur nicht gemeldet"; }

# gültige Signatur: weiter bis zum Entpacken (das Ersatzpaket ist kein tar.gz)
echo 0 >"$t/verify-rc"
if run v0.8.0; then fail "Ersatzpaket eingespielt"; fi
grep -q "Paket nicht entpackbar" "$ST" || { cat "$ST" "$t/out"; fail "nach gültiger Signatur nicht weiter geprüft"; }

# Austausch der Programme mit einem echten Paket; systemctl, runuser und sleep sind Ersatz.
mkdir -p "$t/neu"
printf '#!/bin/sh\necho neu\n' >"$t/neu/hive"; cp "$t/neu/hive" "$t/neu/honeypot"
printf 'v0.8.0\n' >"$t/neu/VERSION"
(cd "$t/neu" && tar -czf "$rel/$pkg" hive honeypot VERSION)
printf '%s  %s\n' "$(sha256sum <"$rel/$pkg" | cut -d' ' -f1)" "$pkg" >"$rel/SHA256SUMS"
cat >"$t/bin/systemctl" <<EOS
#!/bin/sh
echo "\$*" >>"$t/dienste"
[ "\$1" != is-active ] || exit \$(cat "$t/aktiv")
exit 0
EOS
for c in runuser sleep; do printf '#!/bin/sh\nexit 0\n' >"$t/bin/$c"; done
chmod +x "$t/bin/"*
D="$t/root/opt/hivornet"
printf '#!/bin/sh\n' >"$D/honeypot"
cp "$D/hive" "$t/hive.alt"
echo 0 >"$t/aktiv"

# Speicher voll: cp nach $DEST scheitert. Nichts anhalten, nichts tauschen, Fehler melden.
cat >"$t/bin/cp" <<EOS
#!/bin/sh
for a; do z=\$a; done
case "\$z" in *honeypot.neu) exit 1;; esac
exec /bin/cp "\$@"
EOS
chmod +x "$t/bin/cp"
: >"$t/dienste"
if run v0.8.0; then fail "voller Speicher als Erfolg gemeldet"; fi
grep -q "Speicher voll" "$ST" || { cat "$ST" "$t/out"; fail "Grund fehlt"; }
[ "$(cat "$D/VERSION")" = v0.7.0-beta.3 ] || fail "VERSION trotz Fehler geändert"
cmp -s "$D/hive" "$t/hive.alt" || fail "Programm trotz Fehler getauscht"
! grep -q stop "$t/dienste" || fail "Dienste angehalten"
[ ! -e "$D/hive.neu" ] || fail "Rest liegen geblieben"
rm "$t/bin/cp"

# Neue Version stürzt ab: alles zurück, auch die Versionsnummer
echo 1 >"$t/aktiv"
if run v0.8.0; then fail "abgestürzte Version als Erfolg gemeldet"; fi
grep -q "alte Version wiederhergestellt" "$ST" || { cat "$ST" "$t/out"; fail "Rückfall nicht gemeldet"; }
[ "$(cat "$D/VERSION")" = v0.7.0-beta.3 ] || fail "VERSION nach dem Rückfall falsch"
cmp -s "$D/hive" "$t/hive.alt" || fail "altes Programm nicht zurück"

# Normalfall
echo 0 >"$t/aktiv"
run v0.8.0 || { cat "$ST" "$t/out"; fail "Update gescheitert"; }
grep -q "Aktualisiert auf v0.8.0" "$ST" || fail "Erfolg nicht gemeldet"
[ "$(cat "$D/VERSION")" = v0.8.0 ] || fail "VERSION nicht aktualisiert"
cmp -s "$D/honeypot" "$t/neu/honeypot" || fail "Programm nicht getauscht"

echo "hivornet-update: alle Prüfungen bestanden"
