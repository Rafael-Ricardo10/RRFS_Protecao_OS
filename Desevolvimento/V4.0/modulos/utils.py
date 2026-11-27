#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Utils - RRFS Proteção OS
Funções utilitárias compartilhadas
"""

import os
import re
import json
import shlex
import logging
import threading
import subprocess
from collections import deque
from datetime import datetime

logger = logging.getLogger('RRFS.Utils')

# Lock global: apenas UMA operação de pacotes (apt/flatpak) por vez
LOCK_PACOTES = threading.Lock()

_RE_USUARIO = re.compile(r'^[a-z_][a-z0-9_-]{0,31}\$?$')


def executar_comando(
    cmd,
    timeout: int = 60,
    shell: bool = True,
    capturar_erro: bool = True
) -> dict:
    """
    Executa comando e retorna dict padronizado.
    - cmd str  + shell=True  -> via shell (use só com dados confiáveis)
    - cmd list + shell=False -> sem shell (seguro contra injeção)
    Sempre em locale C (saídas previsíveis) e tolerante a bytes inválidos.
    """
    if isinstance(cmd, (list, tuple)):
        shell = False
    cmd_txt = cmd if isinstance(cmd, str) else ' '.join(
        shlex.quote(str(c)) for c in cmd
    )
    resultado = {
        'sucesso': False,
        'saida':   '',
        'erro':    '',
        'codigo':  -1,
        'cmd':     cmd_txt,
    }
    try:
        proc = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            errors='replace',
            timeout=timeout,
            env={
                **os.environ,
                'DEBIAN_FRONTEND': 'noninteractive',
                'LC_ALL': 'C',
                'LANG': 'C',
            }
        )
        resultado['codigo']  = proc.returncode
        resultado['saida']   = proc.stdout.strip()
        resultado['erro']    = proc.stderr.strip()
        resultado['sucesso'] = (proc.returncode == 0)

        if not resultado['sucesso'] and capturar_erro:
            logger.debug(
                f"Cmd falhou [{proc.returncode}]: "
                f"{cmd_txt[:80]} | err: {proc.stderr[:100]}"
            )
    except subprocess.TimeoutExpired:
        resultado['erro'] = f'Timeout ({timeout}s): {cmd_txt[:60]}'
        logger.warning(resultado['erro'])
    except Exception as e:
        resultado['erro'] = str(e)
        logger.error(f"executar_comando: {e} | cmd: {cmd_txt[:60]}")

    return resultado


def validar_usuario(nome: str) -> bool:
    """Nome de usuário Linux válido (evita injeção de comando)."""
    return bool(nome) and bool(_RE_USUARIO.match(nome))


def rodar_como_usuario(usuario: str, args: list,
                       timeout: int = 60) -> dict:
    """
    Executa um comando COMO outro usuário, sem shell.
    Define HOME e XDG_RUNTIME_DIR corretamente (Flatpak --user precisa).
    """
    if not validar_usuario(usuario):
        return {'sucesso': False, 'saida': '', 'erro': 'usuário inválido',
                'codigo': -1, 'cmd': ''}
    try:
        import pwd
        pw = pwd.getpwnam(usuario)
    except Exception as e:
        return {'sucesso': False, 'saida': '', 'erro': str(e),
                'codigo': -1, 'cmd': ''}
    cmd = [
        'runuser', '-u', usuario, '--',
        'env',
        f'HOME={pw.pw_dir}',
        f'XDG_RUNTIME_DIR=/run/user/{pw.pw_uid}',
        f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{pw.pw_uid}/bus',
    ] + list(args)
    return executar_comando(cmd, timeout=timeout)


def formatar_tamanho(bytes_: int) -> str:
    """Formata bytes para unidade legível."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_ < 1024:
            return f"{bytes_:.1f} {unit}"
        bytes_ /= 1024
    return f"{bytes_:.1f} PB"


def formatar_data(iso_str: str) -> str:
    """Converte ISO para formato pt-BR."""
    try:
        if not iso_str or iso_str == '--':
            return '--'
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime('%d/%m/%Y %H:%M')
    except Exception:
        return iso_str


def obter_usuarios_sistema() -> list:
    """
    Usuários reais do sistema (UID 1000-59999, shell de login válido).
    Lê /etc/shells em vez de uma lista fixa.
    """
    usuarios = []
    shells_validos = set()
    try:
        with open('/etc/shells', 'r') as f:
            for l in f:
                l = l.strip()
                if l and not l.startswith('#') and 'nologin' not in l \
                        and not l.endswith('/false'):
                    shells_validos.add(l)
    except Exception:
        shells_validos = {
            '/bin/bash', '/bin/sh', '/bin/zsh', '/bin/fish',
            '/usr/bin/bash', '/usr/bin/zsh', '/usr/bin/fish',
        }
    try:
        with open('/etc/passwd', 'r') as f:
            for linha in f:
                linha = linha.strip()
                if not linha or linha.startswith('#'):
                    continue
                partes = linha.split(':')
                if len(partes) < 7:
                    continue
                nome  = partes[0]
                uid   = int(partes[2]) if partes[2].isdigit() else 0
                gid   = int(partes[3]) if partes[3].isdigit() else 0
                home  = partes[5]
                shell = partes[6]
                if 1000 <= uid < 60000 and shell in shells_validos \
                        and validar_usuario(nome) \
                        and home.startswith('/') and os.path.isdir(home):
                    usuarios.append({
                        'nome': nome, 'uid': uid, 'gid': gid,
                        'home': home, 'shell': shell,
                    })
    except Exception as e:
        logger.error(f"obter_usuarios_sistema: {e}")
    return usuarios


def verificar_root() -> bool:
    """Verifica se está rodando como root."""
    return os.geteuid() == 0


def em_bateria() -> bool:
    """True se o notebook está rodando na bateria (sem AC)."""
    base = '/sys/class/power_supply'
    try:
        tem_ac = False
        ac_on = False
        for nome in os.listdir(base):
            tipo = ler_arquivo(f'{base}/{nome}/type').strip()
            if tipo == 'Mains':
                tem_ac = True
                if ler_arquivo(f'{base}/{nome}/online').strip() == '1':
                    ac_on = True
        return tem_ac and not ac_on
    except Exception:
        return False


def ram_total_mb() -> int:
    """RAM total em MB."""
    try:
        with open('/proc/meminfo') as f:
            for l in f:
                if l.startswith('MemTotal:'):
                    return int(l.split()[1]) // 1024
    except Exception:
        pass
    return 4096


def tail_arquivo(path: str, n: int = 100) -> list:
    """Últimas N linhas de um arquivo, sem shell."""
    try:
        with open(path, 'r', errors='replace') as f:
            return [l.rstrip('\n') for l in deque(f, maxlen=n)]
    except Exception as e:
        logger.debug(f"tail_arquivo {path}: {e}")
        return []


def ler_arquivo(path: str, padrao: str = '') -> str:
    """Lê arquivo com fallback seguro."""
    try:
        with open(path, 'r') as f:
            return f.read()
    except Exception:
        return padrao


def escrever_arquivo(path: str, conteudo: str, modo: int = None) -> bool:
    """Escrita ATÔMICA (tmp + rename): nunca deixa arquivo pela metade."""
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = f'{path}.rrfs-tmp'
        with open(tmp, 'w') as f:
            f.write(conteudo)
            f.flush()
            os.fsync(f.fileno())
        if modo is not None:
            os.chmod(tmp, modo)
        os.replace(tmp, path)
        return True
    except Exception as e:
        logger.error(f"escrever_arquivo {path}: {e}")
        return False


def salvar_json(path: str, obj, modo: int = 0o600) -> bool:
    """Salva JSON de forma atômica."""
    return escrever_arquivo(
        path,
        json.dumps(obj, indent=2, ensure_ascii=False),
        modo
    )
