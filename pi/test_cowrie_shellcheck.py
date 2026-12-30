# Prüft die Anpassung "Shellcheck" aus hivornet-cowrie-install: Bots prüfen mit
# "sh -c '… if ! _filter_find_utility "$u"; then …'" über sh, /usr/bin/sh, bash, dash …, ob die
# Shell echt ist (Mitschnitt eines Bots "SSH-2.0-Go"). Cowrie meldete dabei "!: command not found"
# und kehrte den Status nicht um, für /usr/bin/sh, /usr/bin/bash, dash und /bin/dash kam
# "cannot execute binary file: Exec format error". Geprüft werden die Reihe des Bots in allen
# Varianten, "!", return, shift, command, type, which, sort und die Grenze für Shell-Funktionen.
# Wo der Container eine echte Shell hat, muss Cowrie dasselbe ausgeben.
#
# Läuft wie test_cowrie_proc_self.py im Cowrie-Verzeichnis mit der Python-Umgebung von Cowrie,
# siehe test_cowrie_install.sh:
#   cd /opt/hivornet/cowrie && PYTHONPATH=src:/tmp /opt/hivornet/cowrie-env/bin/python3 -m unittest -v test_cowrie_shellcheck
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

os.environ.setdefault("COWRIE_HONEYPOT_DATA_PATH", "data")
os.environ.setdefault("COWRIE_HONEYPOT_DOWNLOAD_PATH", tempfile.gettempdir())
os.environ.setdefault("COWRIE_SHELL_FILESYSTEM", "src/cowrie/data/fs.pickle")

from cowrie.insults import insults  # noqa: E402
from cowrie.shell import hivornet_ai, honeypot, protocol  # noqa: E402
from cowrie.shell.server import CpuAllowance, ExpansionAllowance  # noqa: E402
from cowrie.test.eventcapture import CaptureSink, make_exec_transport  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402

SQ = "'\"'\"'"  # ein einfaches Anführungszeichen innerhalb von sh -c '…'

# Die Prüfreihe des Bots, nachgebaut nach dem Mitschnitt: Funktionen _filter_try und
# _filter_find_utility mit $(which …), case … in /*), [ "$a" = "$b" ], continue, return, "$@",
# shift und Umleitungen </dev/null >/dev/null 2>&1, dann die Schleife mit "if !".
BOT = (
    '_filter_try() { "$@" </dev/null >/dev/null 2>&1; }\n'
    "_filter_find_utility() {\n"
    '  _filter_u=$1; shift\n'
    '  _filter_p=$(which "$_filter_u" 2>/dev/null)\n'
    '  case "$_filter_p" in\n'
    '    /*) if _filter_try test -x "$_filter_p"; then return 0; fi ;;\n'
    "  esac\n"
    "  for _filter_d in /usr/local/bin /usr/bin /bin; do\n"
    '    if [ "$_filter_d" = "/usr/local/bin" ]; then continue; fi\n'
    '    if _filter_try test -x "$_filter_d/$_filter_u"; then return 0; fi\n'
    "  done\n"
    "  return 1\n"
    "}\n"
    'for u in {utils}; do if ! _filter_find_utility "$u"; then '
    "printf '%s\\n' check_7f3a_utility-failed; exit 1; fi; done; printf '%s\\n' check_7f3a_utilities-ok; "
)
UTILS = "uname true cat sort head tail wc date"
SHELLS = ["sh", "/bin/sh", "bash", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "dash", "/bin/dash", "/usr/bin/dash"]


def bot_line(shell: str, utils: str = UTILS) -> str:
    script = BOT.replace("{utils}", utils)
    return (
        f"{shell} -c '" + script.replace("'", SQ) + "' ; _filter_status=$?; "
        "printf '\\n%s:%s\\n' check_7f3a_end \"$_filter_status\""
    )


def setUpModule() -> None:
    # Ohne Token fragt Cowrie den Hive nie: unbekannte Befehle bleiben "command not found",
    # der Test braucht kein Netz und läuft synchron.
    hivornet_ai.HiveAI.token = lambda self: ""  # type: ignore[method-assign]


def run_cowrie(cmd: str) -> tuple[str, int]:
    out = bytearray()
    done: dict[str, int] = {}

    def ended(reason: object = None) -> None:
        value = getattr(reason, "value", None)
        done["code"] = getattr(value, "exitCode", 0) if value is not None else 0

    transport = make_exec_transport(CaptureSink(), processEnded=ended)
    transport.write = out.extend
    lsp = insults.LoggingServerProtocol(protocol.HoneyPotExecProtocol, FakeAvatar(FakeServer()), cmd.encode())
    lsp.makeConnection(transport)
    if "code" not in done:
        raise AssertionError(f"Cowrie hat nicht zu Ende gerechnet: {cmd!r} -> {bytes(out)!r}")
    return out.decode(errors="replace").replace("\r\n", "\n"), done["code"]


def run_real(sh: str, cmd: str) -> tuple[str, int]:
    env = dict(os.environ, LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    p = subprocess.run(
        [sh, "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=20, env=env
    )
    return p.stdout.decode(errors="replace"), p.returncode


class BotCheckTests(unittest.TestCase):
    def test_reihe_des_bots_in_allen_shells(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                out, _ = run_cowrie(bot_line(shell))
                self.assertNotIn("command not found", out)
                self.assertNotIn("Exec format error", out)
                self.assertNotIn("utility-failed", out)
                self.assertIn("check_7f3a_utilities-ok\n", out)
                self.assertIn("\ncheck_7f3a_end:0\n", out)

    def test_fehlendes_werkzeug_faellt_auf(self) -> None:
        # "!" darf nicht immer bestehen: ein Werkzeug, das es nicht gibt, muss die Reihe abbrechen
        out, _ = run_cowrie(bot_line("sh", "uname gibtsnicht42 date"))
        self.assertIn("check_7f3a_utility-failed\n", out)
        self.assertNotIn("utilities-ok", out)
        self.assertIn("\ncheck_7f3a_end:1\n", out)

    def test_wie_echte_shell(self) -> None:
        sh = shutil.which("sh")
        if not sh or not shutil.which("which"):
            self.skipTest("keine echte sh mit which im Container")
        line = bot_line("sh")
        self.assertEqual(run_cowrie(line)[0], run_real(sh, line)[0])


class BangTests(unittest.TestCase):
    CASES = [
        ("! false; echo $?", "0\n"),
        ("! true; echo $?", "1\n"),
        ("! ! true; echo $?", "0\n"),
        ("true && ! false && echo ja", "ja\n"),
        ("! true || echo nein", "nein\n"),
        ("! true && echo nie; echo $?", "1\n"),
        ("if ! false; then echo dann; else echo sonst; fi", "dann\n"),
        ("if ! true; then echo dann; else echo sonst; fi", "sonst\n"),
        ("for i in 1 2; do ! true; echo $i:$?; done", "1:1\n2:1\n"),
        ("while ! true; do echo nie; done; echo aus", "aus\n"),
        ("f() { ! false; }; f; echo $?; f; echo $?", "0\n0\n"),
        ("f() { return 3; }; ! f; echo $?", "0\n"),
        ("! true | false; echo $?", "0\n"),
        ("! false | true; echo $?", "1\n"),
        ("x=! ; echo $x", "!\n"),
        ("echo ! a", "! a\n"),
    ]

    def test_verneinung(self) -> None:
        for cmd, want in self.CASES:
            with self.subTest(cmd=cmd):
                out, _ = run_cowrie(cmd)
                self.assertEqual(out, want)
                out, _ = run_cowrie("sh -c '" + cmd.replace("'", SQ) + "'")
                self.assertEqual(out, want)

    def test_wie_echte_shells(self) -> None:
        shells = [s for s in ("sh", "bash", "dash") if shutil.which(s)]
        if not shells:
            self.skipTest("keine echte Shell im Container")
        for sh in shells:
            for cmd, want in self.CASES:
                # dash (Debians sh) lehnt ein doppeltes "!" als Syntaxfehler ab, nur bash erlaubt es
                if sh in ("sh", "dash") and cmd.startswith("! !"):
                    continue
                with self.subTest(sh=sh, cmd=cmd):
                    self.assertEqual(run_real(shutil.which(sh) or sh, cmd)[0], want)

    def test_exit_status(self) -> None:
        self.assertEqual(run_cowrie("! true")[1], 1)
        self.assertEqual(run_cowrie("! false")[1], 0)
        self.assertEqual(run_cowrie("sh -c '! true'")[1], 1)


class BuiltinTests(unittest.TestCase):
    def test_return(self) -> None:
        self.assertEqual(run_cowrie("f() { return 3; echo nie; }; f; echo $?")[0], "3\n")
        self.assertEqual(run_cowrie("f() { false; return; }; f; echo $?")[0], "1\n")
        self.assertEqual(
            run_cowrie("f() { for i in 1 2 3; do if [ $i = 2 ]; then return 4; fi; echo $i; done; echo nie; }; f; echo $?")[0],
            "1\n4\n",
        )
        # nach return läuft die Schleife des Aufrufers weiter, break/continue gelten ihr
        self.assertEqual(
            run_cowrie("f() { return 0; }; for i in a b; do f; echo $i; done; for j in c d; do f; break; done; echo $j")[0],
            "a\nb\nc\n",
        )
        self.assertEqual(run_cowrie("f() { set -- x; return 0; }; set -- a b; f q; echo $1 $#")[0], "a 2\n")
        out, _ = run_cowrie("return 2; echo $?")
        self.assertIn("return: can only `return' from a function or sourced script", out)
        self.assertTrue(out.endswith("\n2\n"), out)  # wie bash 5.2

    def test_shift_und_local(self) -> None:
        self.assertEqual(run_cowrie('set -- a b c; shift; echo "$1 $#"')[0], "b 2\n")
        self.assertEqual(run_cowrie('f() { shift 2; echo "$@"; }; f x y z')[0], "z\n")
        self.assertEqual(run_cowrie("set -- a; shift 3; echo $? $1")[0], "1 a\n")
        self.assertEqual(run_cowrie('f() { local a=1 b; echo "$a"; }; f; echo $?')[0], "1\n0\n")
        self.assertNotIn("command not found", run_cowrie("local x=1")[0])
        self.assertEqual(run_cowrie("f() { x=a; (local x=b; echo $x); echo $x; }; f")[0], "b\na\n")
        self.assertEqual(run_cowrie("sh -c 'set -- a; shift 3; echo $?'")[0], "sh: 1: shift: can't shift that many\n2\n")

    def test_command_type_which(self) -> None:
        self.assertEqual(run_cowrie("command -v uname")[0], "/usr/bin/uname\n")
        self.assertEqual(run_cowrie("command -v cd; command -v if")[0], "cd\nif\n")
        self.assertEqual(run_cowrie("command -v gibtsnicht42; echo $?")[0], "1\n")
        self.assertEqual(run_cowrie("f() { :; }; command -v f")[0], "f\n")
        self.assertEqual(run_cowrie("echo() { printf 'f\\n'; }; command echo hi; echo da")[0], "hi\nf\n")
        self.assertEqual(run_cowrie("type cd")[0], "cd is a shell builtin\n")
        self.assertEqual(run_cowrie("type uname")[0], "uname is /usr/bin/uname\n")
        self.assertEqual(run_cowrie("type -t if; type -t cd; type -t uname")[0], "keyword\nbuiltin\nfile\n")
        out, code = run_cowrie("type gibtsnicht42")
        self.assertIn("type: gibtsnicht42: not found", out)
        self.assertEqual(code, 1)
        # Debian (usrmerge): /usr/bin vor /bin im PATH, nur der erste Treffer
        self.assertEqual(run_cowrie("which uname")[0], "/usr/bin/uname\n")
        self.assertEqual(run_cowrie("which -a uname")[0], "/usr/bin/uname\n/bin/uname\n")
        self.assertEqual(run_cowrie("which gibtsnicht42; echo $?")[0], "1\n")
        self.assertEqual(run_cowrie("which /bin/sh")[0], "/bin/sh\n")
        out, _ = run_cowrie("hash uname; hash gibtsnicht42; echo $?")
        self.assertIn("hash: gibtsnicht42: not found", out)
        self.assertTrue(out.endswith("1\n"), out)

    def test_wie_echte_shells(self) -> None:
        cmds = ["command -v uname", "command -v cd", "type cd", "type uname", "command -v sort"]
        for sh in [s for s in ("bash", "dash") if shutil.which(s)]:
            for cmd in cmds:
                with self.subTest(sh=sh, cmd=cmd):
                    self.assertEqual(run_cowrie(f"{sh} -c '{cmd}'")[0], run_real(shutil.which(sh) or sh, cmd)[0])

    def test_pfade_der_programme(self) -> None:
        # /usr/bin/uname, /bin/cat … laufen wie uname, cat (kein "Exec format error")
        for path, name in [("/usr/bin/uname", "uname"), ("/usr/bin/true", "true"), ("/usr/bin/date +%Y", "date +%Y")]:
            with self.subTest(path=path):
                out, code = run_cowrie(path)
                self.assertNotIn("Exec format error", out)
                self.assertEqual((out, code), run_cowrie(name))
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.assertEqual(run_cowrie(f"{shell} -c 'echo $((41*396+93))'"), ("16329\n", 0))

    def test_sort(self) -> None:
        cases = [
            ("printf 'b\\na\\nc\\n' | sort", "a\nb\nc\n"),
            ("printf '10\\n9\\n-1\\n' | sort -n", "-1\n9\n10\n"),
            ("printf '10\\n9\\n' | sort -rn", "10\n9\n"),
            ("printf 'a\\nb\\na\\n' | sort -u", "a\nb\n"),
            ("printf 'B\\na\\nC\\n' | sort", "B\nC\na\n"),
            ("printf 'B\\na\\nC\\n' | sort -f", "a\nB\nC\n"),
            ("sort </dev/null; echo $?", "0\n"),
        ]
        for cmd, want in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], want)
                if shutil.which("sort"):
                    self.assertEqual(run_real(shutil.which("sh") or "sh", cmd)[0], want)
        self.assertTrue(run_cowrie("sort --version")[0].startswith("sort (GNU coreutils) "))


class SafetyTests(unittest.TestCase):
    def test_endlose_rekursion_endet(self) -> None:
        out, code = run_cowrie("f() { f; }; f; echo nie")
        self.assertIn("f: maximum function nesting level exceeded (1000)", out)
        self.assertNotIn("nie", out)
        self.assertEqual(code, 1)
        out, _ = run_cowrie("g() { g; g; }; g")
        self.assertIn("maximum function nesting level exceeded", out)
        # danach geht es in einer neuen Zeile normal weiter
        out, code = run_cowrie("sh -c 'f() { f; }; f'; echo weiter")
        self.assertTrue(out.endswith("weiter\n"), out)
        self.assertEqual(code, 0)

    def test_grenzen_mindestens_so_streng(self) -> None:
        # Neue Cowrie-Versionen dürfen die Grenzen gegen Endlosschleifen nicht lockern
        self.assertLessEqual(honeypot.MAX_COMMANDS_PER_LINE, 50000)
        self.assertLessEqual(honeypot.MAX_FUNCTION_DEPTH, 1000)
        self.assertLessEqual(honeypot.MAX_WHILE_ITERATIONS, 1000)
        self.assertLessEqual(honeypot.MAX_FOR_ITEMS, 10000)
        self.assertLessEqual(honeypot.MAX_SECONDS_PER_TURN, 5)
        self.assertTrue(0 < CpuAllowance.limit <= 30)
        self.assertTrue(0 < ExpansionAllowance.limit <= 1 << 20)

    def test_rekursion_ueber_untershells_endet(self) -> None:
        # run_cowrie meldet einen Fehler, wenn die Sitzung hängen bleibt; hier stieß Python an seine
        # Rekursionsgrenze, bevor die Grenze für Funktionen griff
        for body in ["x=$(f)", "(f)", "f | f", "x=$(f | f)", "sh -c 'echo a' >/dev/null; (f)"]:
            with self.subTest(body=body):
                out, _ = run_cowrie(f"f() {{ {body}; }}; f")
                self.assertNotIn("Traceback", out)
        self.assertEqual(run_cowrie("f() { x=$(f); }; f; echo weiter")[0], "weiter\n")
        # gewöhnliche Verschachtelung bleibt möglich
        cmd = "f() { if [ $1 -gt 0 ]; then echo $(f $(($1-1)))x; fi; }; f 15"
        self.assertEqual(run_cowrie(cmd)[0], "x" * 15 + "\n")

    def test_seq_begrenzt(self) -> None:
        out, _ = run_cowrie("seq 0." + "0" * 5000 + "1 1 3")
        self.assertLess(len(out), 200)
        self.assertLessEqual(int(run_cowrie("seq 1 100000000 | wc -l")[0]), 100000)

    def test_viele_ausrufezeichen(self) -> None:
        self.assertEqual(run_cowrie("! " * 200 + "true; echo $?")[0], "0\n")

    def test_budget_je_zeile(self) -> None:
        # Drei verschachtelte Schleifen (eine Million Durchläufe) enden still nach dem Budget
        loops = "for i in $(seq 1 100); do for j in $(seq 1 100); do for k in $(seq 1 100); do :; done; done; done"
        out, code = run_cowrie(loops + "; echo nie")
        self.assertNotIn("nie", out)
        self.assertEqual(code, 1)
        # auch in sh -c: die ganze Zeile endet, nicht nur die innere Shell
        out, _ = run_cowrie(f"sh -c '{loops}'; echo weiter")
        self.assertEqual(out, "")
        # übliche Skripte bleiben weit darunter
        out, _ = run_cowrie("for i in $(seq 1 2000); do echo $i >/dev/null; done; echo fertig")
        self.assertEqual(out, "fertig\n")
        out, _ = run_cowrie(bot_line("sh"))
        self.assertIn("check_7f3a_utilities-ok\n", out)


def real_shell(name: str) -> str | None:
    return shutil.which(name)


def same_as_real(test: unittest.TestCase, sh: str, cmd: str) -> None:
    """cmd in Cowrie (SSH-Exec, darin bash) und in der echten Shell sh müssen dasselbe ausgeben."""
    real = real_shell(sh)
    if not real:
        test.skipTest(f"kein {sh} im Container")
    test.assertEqual(run_cowrie(cmd)[0], run_real(real, cmd)[0], cmd)


class DashTests(unittest.TestCase):
    """Fehlermeldungen in der Form von dash, wenn die Shell als sh oder dash läuft (Debian: /bin/sh ist dash)."""

    def test_nicht_gefunden(self) -> None:
        for sh in ["sh", "/bin/sh", "/usr/bin/sh", "dash", "/bin/dash", "/usr/bin/dash"]:
            with self.subTest(sh=sh):
                out, code = run_cowrie(f"{sh} -c 'gibtsnicht42'")
                self.assertEqual(out, f"{sh}: 1: gibtsnicht42: not found\n")
                self.assertEqual(code, 127)
        for sh in ["bash", "/bin/bash", "/usr/bin/bash"]:
            with self.subTest(sh=sh):
                self.assertEqual(run_cowrie(f"{sh} -c 'gibtsnicht42'")[0], f"{sh}: line 1: gibtsnicht42: command not found\n")

    def test_wie_echtes_dash_und_bash(self) -> None:
        cmds = [
            "sh -c 'gibtsnicht42'; echo $?",
            "sh -c 'true\ngibtsnicht42'",
            "sh -c '/gibtsnicht42'",
            "sh -c '/etc'",
            "bash -c 'gibtsnicht42'; echo $?",
            "bash -c 'true\ngibtsnicht42'",
        ]
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                same_as_real(self, "bash", cmd)

    def test_type_und_local_in_dash(self) -> None:
        self.assertEqual(run_cowrie("sh -c 'f() { :; }; type f'")[0], "f is a shell function\n")
        out, code = run_cowrie("sh -c 'type gibtsnicht42'")
        self.assertEqual((out, code), ("gibtsnicht42: not found\n", 127))
        for cmd in ["sh -c 'f() { :; }; type f'", "sh -c 'type gibtsnicht42; echo $?'", "sh -c 'type cd; type uname'"]:
            with self.subTest(cmd=cmd):
                same_as_real(self, "bash", cmd)


class ShellArgsTests(unittest.TestCase):
    """sh -c 'skript' name a b: name wird $0, a b werden $1 $2; Optionen vor -c; Zuweisungen davor."""

    CASES = [
        ("sh -c 'echo \"$0|$1|$2|$#\"' name a b", "name|a|b|2\n"),
        ("bash -c 'echo $0 $#'", "bash 0\n"),
        ("/usr/bin/dash -c 'echo $0'", "/usr/bin/dash\n"),
        ("sh -c 'echo $#; shift; echo $1' x y z", "2\nz\n"),
        ("sh -c 'echo \"$@\"' x 'a b' c", "a b c\n"),
        ("set -- p q; sh -c 'echo $#'", "0\n"),
        ("sh -e -c 'echo $0' n", "n\n"),
        ("bash -ec 'echo $1' n eins", "eins\n"),
        ("X=1 sh -c 'echo $X'", "1\n"),
        ("echo 'echo $0' | sh", "sh\n"),
    ]

    def test_argumente(self) -> None:
        for cmd, want in self.CASES:
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], want)

    def test_wie_echte_shell(self) -> None:
        for cmd, want in self.CASES:
            with self.subTest(cmd=cmd):
                if real_shell("bash"):
                    self.assertEqual(run_real(real_shell("bash") or "bash", cmd)[0], want)

    def test_dollar_null(self) -> None:
        self.assertEqual(run_cowrie("echo $0")[0], "bash\n")
        self.assertEqual(run_cowrie("set -- a; echo $0")[0], "bash\n")


class EnvTests(unittest.TestCase):
    CASES = [
        ("/usr/bin/env sh -c 'echo $0'", "sh\n"),
        ("env bash -c 'echo hi'", "hi\n"),
        ("env -i sh -c 'echo ok'", "ok\n"),
        ("env -u HOME sh -c 'echo ok'", "ok\n"),
        ("env X=1 Y=2 sh -c 'echo $X$Y'", "12\n"),
        ("env -- echo hi", "hi\n"),
        ("env echo hi; echo $?", "hi\n0\n"),
        ("env false; echo $?", "1\n"),
    ]

    def test_env_fuehrt_aus(self) -> None:
        for cmd, want in self.CASES:
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], want)
                if real_shell("bash"):
                    self.assertEqual(run_real(real_shell("bash") or "bash", cmd)[0], want)

    def test_env_ohne_befehl_zeigt_umgebung(self) -> None:
        self.assertIn("PATH=", run_cowrie("env")[0])


class FunctionTests(unittest.TestCase):
    def test_type_zeigt_koerper(self) -> None:
        cmd = "f() { echo a; echo b; }; type f"
        self.assertEqual(run_cowrie(cmd)[0], "f is a function\nf () \n{ \n    echo a;\n    echo b\n}\n")
        same_as_real(self, "bash", cmd)
        same_as_real(self, "bash", "g() { x=1; printf '%s;\\n' \"$x\"; }; type g")

    def test_local_je_aufruf(self) -> None:
        cases = [
            ("x=g; f() { local x=l; echo $x; }; f; echo $x", "l\ng\n"),
            ('x=g; f() { local x; echo "[$x]"; }; f; echo $x', "[]\ng\n"),
            ("f() { local y=1; g; echo $y; }; g() { local y=2; echo $y; }; f; echo \"[$y]\"", "2\n1\n[]\n"),
            ("f() { local n=$1; if [ $n -gt 0 ]; then f $((n-1)); fi; echo $n; }; f 2", "0\n1\n2\n"),
        ]
        for cmd, want in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], want)
                same_as_real(self, "bash", cmd)
        # dash behält bei "local x" den Wert des Aufrufers
        cmd = "sh -c 'x=g; f() { local x; echo \"[$x]\"; }; f'"
        self.assertEqual(run_cowrie(cmd)[0], "[g]\n")
        same_as_real(self, "bash", cmd)

    def test_return_in_untershell(self) -> None:
        cases = [
            ("f() { x=$(return 3); echo $?; }; f", "3\n"),
            ('f() { y=$(echo a; return 4; echo b); echo "$y $?"; }; f', "a 4\n"),
            ("f() { (return 5); echo $?; }; f", "5\n"),
        ]
        for cmd, want in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], want)
                same_as_real(self, "bash", cmd)


class SystemProgramTests(unittest.TestCase):
    def test_programme_ohne_befehl(self) -> None:
        # Programme des Systems ohne eigenen Cowrie-Befehl: still mit Status 0, nie "Exec format error"
        for cmd in ["/usr/bin/stat", "md5sum </dev/null", "/usr/bin/nl </dev/null", "xargs </dev/null"]:
            with self.subTest(cmd=cmd):
                out, code = run_cowrie(cmd)
                self.assertNotIn("Exec format error", out)
                self.assertNotIn("not found", out)
                self.assertEqual(code, 0)

    def test_seq(self) -> None:
        cases = ["seq 3", "seq 2 4", "seq 1 2 7", "seq 5 -2 1", "seq 0.5 1 2.5", "for i in $(seq 1 3); do echo x$i; done"]
        want = ["1\n2\n3\n", "2\n3\n4\n", "1\n3\n5\n7\n", "5\n3\n1\n", "0.5\n1.5\n2.5\n", "x1\nx2\nx3\n"]
        for cmd, w in zip(cases, want):
            with self.subTest(cmd=cmd):
                self.assertEqual(run_cowrie(cmd)[0], w)
                if shutil.which("seq"):
                    self.assertEqual(run_real(real_shell("sh") or "sh", cmd)[0], w)


if __name__ == "__main__":
    unittest.main()
