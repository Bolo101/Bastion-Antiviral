#!/usr/bin/env python3
"""
avast_install.py – Installe Avast à la demande depuis le dépôt officiel.

Aucun fichier Avast n'est fourni avec ce logiciel : la clé et les paquets sont
téléchargés chez l'éditeur, sur la machine de l'utilisateur. Avast est un
logiciel propriétaire qui demande une licence.
"""
import os
import subprocess
import urllib.request

KEY_URL = "https://repo.avcdn.net/linux-av/doc/avast-gpg-key.asc"
REPO_URL = "https://repo.avcdn.net/linux-av/deb"
EULA_URL = "https://www.avast.com/eula"
KEY_PATH = "/etc/apt/trusted.gpg.d/avast.asc"
LIST_PATH = "/etc/apt/sources.list.d/avast.list"
LOG_PATH = "/var/log/avast-install.log"
# Distributions publiées par Avast ; les autres utilisent les paquets bookworm
SUPPORTED = ("debian-buster", "debian-bullseye", "debian-bookworm",
             "ubuntu-bionic", "ubuntu-focal", "ubuntu-jammy", "ubuntu-noble")
APT = ["apt-get", "-o", "DPkg::Lock::Timeout=300"]


def distribution(os_release: str = "/etc/os-release") -> str:
    values = {}
    try:
        with open(os_release, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep:
                    values[key] = value.strip('"')
    except OSError:
        pass
    name = f"{values.get('ID', '')}-{values.get('VERSION_CODENAME', '')}"
    return name if name in SUPPORTED else "debian-bookworm"


def _run(command, progress_cb) -> bool:
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C.UTF-8"}
    with open(LOG_PATH, "a", encoding="utf-8") as log:
        with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace") as proc:
            for line in proc.stdout:
                log.write(line)
                if line.strip():
                    progress_cb(f"  {line.strip()}")
    return proc.returncode == 0


def _remove_repository() -> None:
    # Un dépôt injoignable ferait échouer les mises à jour suivantes du système
    for path in (LIST_PATH, KEY_PATH):
        try:
            os.remove(path)
        except OSError:
            pass


def install_avast(progress_cb) -> tuple:
    """Retourne (succès, message)."""
    done = False
    try:
        progress_cb("Téléchargement de la clé de signature Avast…")
        with urllib.request.urlopen(KEY_URL, timeout=30) as response:
            key = response.read(1 << 20)
        if b"BEGIN PGP PUBLIC KEY BLOCK" not in key:
            return False, "La clé téléchargée n'est pas une clé de signature."
        with open(KEY_PATH, "wb") as fh:
            fh.write(key)
        os.chmod(KEY_PATH, 0o644)

        progress_cb("Ajout du dépôt officiel Avast…")
        with open(LIST_PATH, "w", encoding="utf-8") as fh:
            fh.write(f"deb [signed-by={KEY_PATH}] {REPO_URL} {distribution()} release\n")
        os.chmod(LIST_PATH, 0o644)

        progress_cb("Actualisation de la liste des paquets…")
        if not _run(APT + ["-o", "APT::Update::Error-Mode=any", "update"], progress_cb):
            return False, f"Dépôt inaccessible : vérifiez le réseau ({LOG_PATH})."

        progress_cb("Installation d'Avast…")
        install = APT + ["install", "-y", "--no-install-recommends"]
        # avast-fss et avast-rest sont facultatifs
        if not (_run(install + ["avast", "avast-fss", "avast-rest", "avast-license"], progress_cb)
                or _run(install + ["avast", "avast-license"], progress_cb)):
            return False, f"Installation impossible (détail : {LOG_PATH})."

        for unit in ("avast.target", "avast"):
            _run(["systemctl", "disable", unit], progress_cb)
        os.makedirs("/etc/avast", mode=0o755, exist_ok=True)
        done = True
        return True, "Avast est installé. Activez maintenant votre licence."
    except OSError as exc:
        return False, f"Installation impossible : {exc}"
    finally:
        if not done:
            _remove_repository()