#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Utils - RRFS Proteção OS
Funções utilitárias compartilhadas
"""

import os
import subprocess
import logging
import threading
from datetime import datetime

logger = logging.getLogger('RRFS.Utils')
_lock_cmd = threading.Lock()


def executar_comando(
    cmd: str,
    timeout: int = 60,
    shell: bool = True,
    capturar_erro: bool = True
) -> dict:
    """
    Executa comando shell e retorna dict padronizado.
    Thread-safe com timeout.
    """
    resultado = {
        'sucesso': False,
        'saida':   '',
        'erro':    '',
        'codigo':  -1,
        'cmd':     cmd,
    }
    try:
        proc = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}
        )
        resultado['codigo']  = proc.returncode
        resultado['saida']   = proc.stdout.strip()
        resultado['erro']    = proc.stderr.strip()
        resultado['sucesso'] = (proc.returncode == 0)

        if not resultado['sucesso'] and capturar_erro:
            logger.debug(
                f"Cmd falhou [{proc.returncode}]: "
                f"{cmd[:80]} | "
                f"err: {proc.stderr[:100]}"
            )
    except subprocess.TimeoutExpired:
        resultado['erro'] = f'Timeout ({timeout}s): {cmd[:60]}'
        logger.warning(resultado['erro'])
    except Exception as e:
        resultado['erro'] = str(e)
        logger.error(f"executar_comando: {e} | cmd: {cmd[:60]}")

    return resultado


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
    Retorna lista de usuários reais do sistema
    (UID >= 1000, shell válido).
    """
    usuarios = []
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
                home  = partes[5]
                shell = partes[6]

                shells_validos = [
                    '/bin/bash', '/bin/sh', '/bin/zsh',
                    '/bin/fish', '/usr/bin/bash',
                    '/usr/bin/zsh', '/usr/bin/fish'
                ]

                if uid >= 1000 and shell in shells_validos:
                    usuarios.append({
                        'nome': nome,
                        'uid':  uid,
                        'home': home,
                        'shell': shell,
                    })
    except Exception as e:
        logger.error(f"obter_usuarios_sistema: {e}")
    return usuarios


def verificar_root() -> bool:
    """Verifica se está rodando como root."""
    return os.geteuid() == 0


def ler_arquivo(path: str, padrao: str = '') -> str:
    """Lê arquivo com fallback seguro."""
    try:
        with open(path, 'r') as f:
            return f.read()
    except Exception:
        return padrao


def escrever_arquivo(path: str, conteudo: str) -> bool:
    """Escreve arquivo com segurança."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(conteudo)
        return True
    except Exception as e:
        logger.error(f"escrever_arquivo {path}: {e}")
        return False
